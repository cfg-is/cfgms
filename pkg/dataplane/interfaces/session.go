// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package interfaces defines the data plane session abstraction for CFGMS.
package interfaces

import (
	"context"
	"errors"
	"fmt"

	"github.com/cfgis/cfgms/pkg/dataplane/types"
)

// ErrConfigNoAnswer is returned by ReceiveConfig when the peer delivered nothing
// for the time the session allows, or could not be reached.
var ErrConfigNoAnswer = errors.New("no answer to the configuration fetch")

// ErrConfigNotConnected is the ErrConfigNoAnswer of a fetch whose stream never
// opened, because the connection under the session was not established in time or
// its dial failed.
var ErrConfigNotConnected = fmt.Errorf("%w: the data connection was not established", ErrConfigNoAnswer)

// ErrConfigUnchanged is returned by ReceiveConfigIfChanged when the peer would
// send the configuration the caller already holds. Nothing was transferred.
var ErrConfigUnchanged = errors.New("the configuration is unchanged")

// DataPlaneSession represents an established data plane connection.
//
// Sessions provide high-level transfer operations (config, DNA, bulk data).
// All methods are thread-safe and can be called concurrently.
type DataPlaneSession interface {
	// =================================================================
	// Identification
	// =================================================================

	// ID returns a unique identifier for this session
	ID() string

	// PeerID returns the peer's identifier
	//
	// For controller-side: Returns the steward ID
	// For steward-side: Returns the controller ID
	PeerID() string

	// =================================================================
	// Configuration Transfers
	// =================================================================

	// SendConfig sends configuration data to the peer
	//
	// Handles serialization, compression, and reliable delivery.
	// Returns when the transfer completes or an error occurs.
	SendConfig(ctx context.Context, config *types.ConfigTransfer) error

	// ReceiveConfig receives configuration data from the peer
	//
	// Blocks until configuration is received, the context is canceled, or
	// nothing arrives for the session's bound (ErrConfigNoAnswer).
	// Handles decompression and deserialization automatically.
	ReceiveConfig(ctx context.Context) (*types.ConfigTransfer, error)

	// ReceiveConfigIfChanged is ReceiveConfig for a caller that holds the
	// configuration with the given ConfigTransfer.ContentID: it returns
	// ErrConfigUnchanged when the peer would send that same configuration. A
	// peer that does not know the check sends the configuration.
	ReceiveConfigIfChanged(ctx context.Context, contentID string) (*types.ConfigTransfer, error)

	// =================================================================
	// DNA Transfers
	// =================================================================

	// SendDNA sends DNA data to the peer
	//
	// DNA transfers include system state, attributes, and metadata.
	// Handles serialization, compression, and reliable delivery.
	SendDNA(ctx context.Context, dna *types.DNATransfer) error

	// ReceiveDNA receives DNA data from the peer
	//
	// Blocks until DNA is received or context is canceled.
	// Handles decompression and deserialization automatically.
	ReceiveDNA(ctx context.Context) (*types.DNATransfer, error)

	// =================================================================
	// Bulk Transfers
	// =================================================================

	// SendBulk sends bulk data to the peer
	//
	// Used for large file transfers, package deployments, or other
	// bulk operations. Handles chunking, flow control, and progress tracking.
	SendBulk(ctx context.Context, bulk *types.BulkTransfer) error

	// ReceiveBulk receives bulk data from the peer
	//
	// Blocks until bulk transfer completes or context is canceled.
	// Handles reassembly and integrity verification.
	ReceiveBulk(ctx context.Context) (*types.BulkTransfer, error)

	// =================================================================
	// Session Management
	// =================================================================

	// Close gracefully closes the session
	//
	// Waits for in-progress transfers to complete (up to context deadline),
	// then closes all streams and the underlying connection.
	Close(ctx context.Context) error

	// IsClosed reports whether the session has been closed
	IsClosed() bool

	// LocalAddr returns the local network address
	LocalAddr() string

	// RemoteAddr returns the peer's network address
	RemoteAddr() string
}
