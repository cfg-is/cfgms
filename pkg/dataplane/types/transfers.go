// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package types provides data transfer types for the data plane communication layer.
//
// This package defines semantic transfer types for controller-steward communication,
// abstracting away transport-specific details (QUIC streams, gRPC, etc.).
package types

import (
	"time"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
)

// DefaultChunkSize is the maximum bytes per gRPC chunk (64 KB).
//
// Authoritative location — importable by both pkg/ and features/ code without
// creating a concrete-provider import dependency.
const DefaultChunkSize = 64 * 1024

// ConfigTransfer represents a configuration data transfer.
//
// Configuration transfers include tenant-specific configuration data,
// policies, and settings that need to be synchronized to stewards.
type ConfigTransfer struct {
	// ID is a unique identifier for this transfer
	ID string `json:"id"`

	// StewardID identifies the target steward
	StewardID string `json:"steward_id"`

	// TenantID identifies the tenant
	TenantID string `json:"tenant_id"`

	// Version is the configuration version
	Version string `json:"version"`

	// ContentID identifies the configuration by the tenant that delivers it and
	// its content: both equal give an equal ContentID, whichever controller node
	// sends it. Version does not,
	// because it counts one of the levels the configuration is merged from. The
	// receiver keeps it and never computes it. Empty when the controller sends
	// none.
	ContentID string `json:"content_id,omitempty"`

	// Timestamp when the transfer was initiated
	Timestamp time.Time `json:"timestamp"`

	// Data contains the serialized configuration payload
	//
	// Typically JSON or protobuf, compressed with gzip or zstd.
	// The provider handles compression/decompression automatically.
	Data []byte `json:"data"`

	// Signature is the cryptographic signature of the data
	//
	// Used to verify data integrity and authenticity. Format depends
	// on the signing algorithm configured in the controller.
	Signature []byte `json:"signature,omitempty"`

	// Metadata contains transfer-specific metadata
	//
	// Examples: compression algorithm, encoding format, priority
	Metadata map[string]string `json:"metadata,omitempty"`
}

// DNATransfer represents a DNA (system state) data transfer.
//
// DNA transfers include system attributes, hardware/software inventory,
// and current state information from stewards to the controller.
type DNATransfer struct {
	// ID is a unique identifier for this transfer
	ID string `json:"id"`

	// StewardID identifies the source steward
	StewardID string `json:"steward_id"`

	// TenantID identifies the tenant
	TenantID string `json:"tenant_id"`

	// Timestamp when the DNA was collected
	Timestamp time.Time `json:"timestamp"`

	// Attributes contains the DNA attributes
	//
	// Typically a map of attribute names to values, serialized as JSON
	// or protobuf. The provider handles compression automatically.
	Attributes []byte `json:"attributes"`

	// FragmentBytes contains ADR-017 fragment snapshots for cluster:* resources,
	// carried on the full-sync path (Delta=false).
	// Each element is a proto-marshaled commonpb.Fragment.
	FragmentBytes [][]byte `json:"fragment_bytes,omitempty"`

	// Delta indicates if this is a delta update
	//
	// If true and Fragments is non-empty, this is a fragment-delta per ADR-017 §7.
	// If true and Fragments is nil, Attributes contains changed attributes only.
	// If false, Attributes contains the complete DNA snapshot.
	Delta bool `json:"delta"`

	// Fragments carries fragment data for partial-sync delta transfers (ADR-017 §7).
	// Populated when Delta=true and the steward supports the fragment-based protocol.
	// When Delta=false, this field is nil and Attributes carries the full snapshot.
	Fragments []*commonpb.Fragment `json:"fragments,omitempty"`

	// Bulk marks a bulk-lane reply (per-object fragments, ADR-017 bulk lane).
	Bulk bool `json:"bulk,omitempty"`

	// BucketRoots carries the bulk-lane bucket roots in reply to bulk=buckets.
	// Exactly 256 entries when set.
	BucketRoots [][]byte `json:"bucket_roots,omitempty"`

	// Manifest carries (fragment_id, fragment_hash) entries in reply to
	// bulk=manifest.
	Manifest []*commonpb.ManifestEntry `json:"manifest,omitempty"`

	// BaseVersion is the DNA version this delta is based on (if Delta=true)
	BaseVersion string `json:"base_version,omitempty"`

	// DriftDiffBytes carries per-resource drift-diff records accumulated since the
	// last sync (ADR-022 §6, Issue #3373). Each element is a JSON-encoded
	// commonpb.DriftDiffRecord. Populated on both full and delta syncs when the
	// steward has accumulated drift records since the previous sync.
	DriftDiffBytes [][]byte `json:"drift_diff_bytes,omitempty"`

	// Metadata contains transfer-specific metadata
	//
	// Examples: compression algorithm, attribute count, collection duration
	Metadata map[string]string `json:"metadata,omitempty"`
}

// BulkTransfer represents a large data transfer.
//
// Bulk transfers are used for file deployments, package installations,
// log collection, or other large data movements. They support chunking,
// resumption, and progress tracking.
type BulkTransfer struct {
	// ID is a unique identifier for this transfer
	ID string `json:"id"`

	// StewardID identifies the steward involved in the transfer
	StewardID string `json:"steward_id"`

	// TenantID identifies the tenant
	TenantID string `json:"tenant_id"`

	// Direction indicates transfer direction
	//
	// "to_steward": Controller → Steward (deployment)
	// "to_controller": Steward → Controller (collection)
	Direction string `json:"direction"`

	// Type indicates the bulk transfer type
	//
	// Examples: "file", "package", "logs", "backup"
	Type string `json:"type"`

	// TotalSize is the total transfer size in bytes
	TotalSize int64 `json:"total_size"`

	// ChunkSize is the size of each chunk in bytes
	ChunkSize int `json:"chunk_size"`

	// Timestamp when the transfer was initiated
	Timestamp time.Time `json:"timestamp"`

	// Data contains the bulk data payload
	//
	// For chunked transfers, this contains the current chunk.
	// The provider handles chunking and reassembly automatically.
	Data []byte `json:"data"`

	// Checksum is the integrity checksum for the data
	//
	// Used to verify data wasn't corrupted during transfer.
	// Format: "algorithm:hash" (e.g., "sha256:abc123...")
	Checksum string `json:"checksum"`

	// Progress tracking (optional, for resumable transfers)
	Progress *TransferProgress `json:"progress,omitempty"`

	// Metadata contains transfer-specific metadata
	//
	// Examples: filename, compression, encryption, priority
	Metadata map[string]string `json:"metadata,omitempty"`
}

// TransferProgress tracks the progress of a bulk transfer.
//
// Used for resumable transfers and progress reporting.
type TransferProgress struct {
	// BytesTransferred is the number of bytes successfully transferred
	BytesTransferred int64 `json:"bytes_transferred"`

	// ChunksCompleted is the number of chunks successfully transferred
	ChunksCompleted int `json:"chunks_completed"`

	// StartTime when the transfer began
	StartTime time.Time `json:"start_time"`

	// LastUpdate when progress was last updated
	LastUpdate time.Time `json:"last_update"`

	// EstimatedCompletion is the estimated completion time
	EstimatedCompletion time.Time `json:"estimated_completion,omitempty"`
}
