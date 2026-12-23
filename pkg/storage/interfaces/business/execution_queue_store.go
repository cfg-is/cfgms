// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package business

import (
	"context"
	"errors"
	"time"
)

// Execution queue states. They mirror the script module's QueueState values;
// the store only needs them to select and transition rows.
const (
	ExecutionQueueStateQueued     = "queued"
	ExecutionQueueStateDispatched = "dispatched"
	ExecutionQueueStateCompleted  = "completed"
	ExecutionQueueStateFailed     = "failed"
	ExecutionQueueStateExpired    = "expired"
	ExecutionQueueStateCancelled  = "cancelled"
)

// ErrDuplicateQueuedExecution is returned by ExecutionQueueStore.Enqueue when a
// queued entry with the same ParamHash already exists for the device.
var ErrDuplicateQueuedExecution = errors.New("duplicate execution: identical script+device+params already queued")

// ErrExecutionQueueEntryNotFound is returned when an entry does not exist for
// the device, or is not in a state the operation accepts.
var ErrExecutionQueueEntryNotFound = errors.New("execution queue entry not found in an eligible state")

// ExecutionQueueEntry is one queued script execution. The columns the store
// queries on are first-class fields; Payload is the feature's complete entry,
// stored opaquely (JSON) and returned as written. State, DispatchedAt and
// CompletedAt are authoritative over any copy inside Payload.
type ExecutionQueueEntry struct {
	ExecutionID  string
	DeviceID     string
	ParamHash    string
	State        string
	QueuedAt     time.Time
	ExpiresAt    time.Time
	DispatchedAt *time.Time
	CompletedAt  *time.Time
	Payload      []byte
	// AlternateParamHash is the ParamHash the same execution has when a node of
	// an adjacent build stores it. Enqueue also refuses the entry when a queued
	// entry of the device carries it. It is only compared, never stored or
	// returned; empty compares nothing.
	AlternateParamHash string
}

// SealedExecutionQueueField is the one field that marks a stored payload as
// sealed: the payload is a JSON object that carries it. An entry in the older
// format has no such field.
const SealedExecutionQueueField = "cfgms_sealed_queue_entry"

// ExecutionQueueUpgradeStore is implemented by an ExecutionQueueStore that nodes
// that store the older format may share. A store that does not implement it holds
// sealed entries only.
type ExecutionQueueUpgradeStore interface {
	// SealedEntriesAllowed reports whether every node that can use the store
	// reads sealed entries. Until it does, the caller stores entries in the older
	// format. Once true it stays true: an earlier node that starts later is
	// refused by the store.
	SealedEntriesAllowed(ctx context.Context) (bool, error)
	// AllowSealedEntries makes SealedEntriesAllowed true when no node that cannot
	// read sealed entries uses the store any more, and returns the new answer. It
	// may wait for a lock, so callers use it in background work.
	AllowSealedEntries(ctx context.Context) (bool, error)
	// ListOlderFormat returns up to limit older-format entries, in any state,
	// whose ExecutionID sorts after afterExecutionID (empty lists from the
	// start), ordered by ExecutionID. A caller pages through them by passing the
	// last ExecutionID of each page, so an entry it could not replace does not
	// hide the ones behind it.
	ListOlderFormat(ctx context.Context, afterExecutionID string, limit int) ([]*ExecutionQueueEntry, error)
	// ReplaceOlderFormat overwrites the ParamHash and Payload of the older-format
	// entry entry.ExecutionID and leaves its state and times as they are now.
	// replaced is false when that entry is no longer in the older format. Returns
	// ErrDuplicateQueuedExecution, and changes nothing, when the entry is queued
	// and another queued entry of the device already has entry.ParamHash.
	ReplaceOlderFormat(ctx context.Context, entry *ExecutionQueueEntry) (replaced bool, err error)
}

// ExecutionQueueStats aggregates queue entries by state.
type ExecutionQueueStats struct {
	TotalEntries      int
	CountsByState     map[string]int
	DeviceQueueDepths map[string]int // queued + dispatched only
}

// ExecutionQueueStore is the durable execution queue for ad-hoc and catalogued
// script runs. In cluster mode it is backed by the shared database so that any
// controller node can dispatch work to the stewards connected to it, whichever
// node accepted the run (Issue #4528). Every method is safe to call
// concurrently from several nodes.
type ExecutionQueueStore interface {
	// Enqueue adds a queued entry. Returns ErrDuplicateQueuedExecution when a
	// queued entry of the same device has this ParamHash or this
	// AlternateParamHash, also when several nodes enqueue at the same time.
	Enqueue(ctx context.Context, entry *ExecutionQueueEntry) error
	// Dequeue atomically claims the device's entries: queued entries past
	// their expiry become expired; the remaining queued entries move to
	// dispatched (DispatchedAt = now); entries already dispatched but not yet
	// acknowledged are returned again for re-dispatch. Concurrent callers never
	// receive the same queued entry.
	Dequeue(ctx context.Context, deviceID string, now time.Time) ([]*ExecutionQueueEntry, error)
	// AcknowledgeCompletion moves a dispatched entry to state (completed or
	// failed). Returns ErrExecutionQueueEntryNotFound when the entry does not
	// exist for the device or is not dispatched.
	AcknowledgeCompletion(ctx context.Context, executionID, deviceID, state string, now time.Time) error
	// Cancel moves a queued or dispatched entry to cancelled. Returns
	// ErrExecutionQueueEntryNotFound otherwise.
	Cancel(ctx context.Context, deviceID, executionID string) error
	// RequeueStale returns dispatched entries older than dispatchedBefore to
	// queued, clearing DispatchedAt, and returns the number re-queued. Such an
	// entry already past its expiry at now becomes expired instead. One whose
	// device already has a queued entry with the same ParamHash stays dispatched
	// (of several identical stale entries one is re-queued); it holds back no
	// other entry, and a later call re-queues or expires it.
	RequeueStale(ctx context.Context, dispatchedBefore, now time.Time) (int, error)
	// CleanupExpired marks queued entries past their expiry as expired.
	// Returns the number expired.
	CleanupExpired(ctx context.Context, now time.Time) (int, error)
	// List returns queued and dispatched entries; an empty deviceID lists all.
	List(ctx context.Context, deviceID string) ([]*ExecutionQueueEntry, error)
	// Get returns the entry of executionID in any state, terminal ones included,
	// or ErrExecutionQueueEntryNotFound.
	Get(ctx context.Context, executionID string) (*ExecutionQueueEntry, error)
	GetStats(ctx context.Context) (ExecutionQueueStats, error)
}
