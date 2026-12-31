// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package business defines business-data storage contracts for CFGMS
package business

import (
	"context"
	"errors"
	"time"
)

// ErrTriggerNotFound is returned when a requested trigger ID does not exist.
var ErrTriggerNotFound = errors.New("trigger not found")

// TriggerUpdatedAtStep is the least amount a trigger write advances updated_at by.
// It is a microsecond because the PostgreSQL store keeps that precision.
const TriggerUpdatedAtStep = time.Microsecond

// NextTriggerUpdatedAt returns the updated_at for a write that replaces a record whose
// stored updated_at is stored: the later of now and stored + TriggerUpdatedAtStep. A zero
// stored (no record yet) gives now. So two writes in the same tick of a coarse wall
// clock, or a writer whose clock lags the stored value, still store a later updated_at.
func NextTriggerUpdatedAt(stored, now time.Time) time.Time {
	if stored.IsZero() {
		return now
	}
	if floor := stored.Add(TriggerUpdatedAtStep); now.Before(floor) {
		return floor
	}
	return now
}

// TriggerRecord is the durable storage representation of a workflow trigger.
//
// All credential material is stored by reference only — the *Ref fields hold
// pkg/secrets keys, not raw credential values. An empty string means no
// credential of that type is configured. The struct design makes it
// structurally impossible to store a cleartext credential: no field has a
// name or type that could hold a raw secret value.
//
// Storage key convention (enforced in Story J): triggers/<tenantID>/<triggerID>
type TriggerRecord struct {
	ID            string    `json:"id"`
	TenantID      string    `json:"tenant_id"`
	Name          string    `json:"name"`
	Type          string    `json:"type"`
	Status        string    `json:"status"` // maps to/from trigger.TriggerStatus in manager layer (Story J)
	WorkflowName  string    `json:"workflow_name"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	WebhookPath   string    `json:"webhook_path"`
	WebhookMethod []string  `json:"webhook_method"`

	// Secret reference IDs — empty string means no credential of this type configured.
	// These hold pkg/secrets keys, never credential values.
	BearerTokenRef     string `json:"bearer_token_ref"`
	HMACSecretRef      string `json:"hmac_secret_ref"`
	APICredentialRef   string `json:"apikey_ref"`
	BasicUsernameRef   string `json:"basic_username_ref"`
	BasicCredentialRef string `json:"basic_password_ref"`

	// ConfigPayload holds the serialized trigger config, which includes the values the
	// trigger passes to its runs (its variables).
	// Authentication fields must be zeroed before marshaling into this field.
	// A store must not interpret it: it can be encrypted (SealedTriggerConfigPrefix).
	ConfigPayload []byte `json:"config_payload,omitempty"`
}

// SealedTriggerConfigPrefix starts every TriggerRecord.ConfigPayload that is
// encrypted. No other payload starts with it.
const SealedTriggerConfigPrefix = `{"cfgms_sealed_trigger_config":`

// TriggerConfig is the configuration of a stored trigger.
type TriggerConfig struct {
	TriggerID string
	Payload   []byte
}

// TriggerConfigUpgradeStore is implemented by a TriggerStore that nodes of an earlier
// build, which store the older form, may share. A store that does not implement it holds
// encrypted configurations only.
type TriggerConfigUpgradeStore interface {
	// SealedConfigAllowed reports whether every node that can use the store reads
	// encrypted configurations. Until it does, the caller stores the older form. Once
	// true it stays true: an earlier node that starts later is refused by the store.
	SealedConfigAllowed(ctx context.Context) (bool, error)
	// AllowSealedConfig makes SealedConfigAllowed true when no node that cannot read
	// encrypted configurations uses the store any more, and returns the new answer. It
	// may wait for a lock, so callers use it in background work.
	AllowSealedConfig(ctx context.Context) (bool, error)
	// ListUnsealedConfigs returns up to limit triggers, in any status, whose
	// configuration is not empty and not encrypted and whose ID sorts after
	// afterTriggerID (empty lists from the start), ordered by ID.
	ListUnsealedConfigs(ctx context.Context, afterTriggerID string, limit int) ([]TriggerConfig, error)
	// ReplaceConfig overwrites the configuration of the trigger with sealed when it
	// still is old, and otherwise changes nothing. No other field changes, updated_at
	// included: the trigger is the same to every node.
	ReplaceConfig(ctx context.Context, triggerID string, old, sealed []byte) error
}

// TriggerStoreFilter constrains ListTriggers queries.
type TriggerStoreFilter struct {
	TenantID string
	Type     string
	Status   string
	Limit    int
	Offset   int
}

// TriggerStore defines the storage interface for workflow trigger persistence.
// Implementations must be safe for concurrent use.
//
// This interface intentionally has zero imports from features/ — the manager
// layer (Story J) owns the mapping between this package's plain string Status
// field and trigger.TriggerStatus.
type TriggerStore interface {
	// StoreTrigger creates or updates a trigger record. The record must have
	// non-empty ID and TenantID fields. A write stores an updated_at later than
	// the one it replaces (NextTriggerUpdatedAt, applied atomically with the
	// write), even when the stored value is ahead of the writer's clock or was
	// written in the same clock tick, and sets record.UpdatedAt to the stored
	// value. Other nodes compare updated_at for equality, so this is what lets
	// them see every change.
	StoreTrigger(ctx context.Context, record *TriggerRecord) error

	// GetTrigger retrieves a trigger by ID. Returns ErrTriggerNotFound when
	// no record with the given ID exists.
	GetTrigger(ctx context.Context, id string) (*TriggerRecord, error)

	// DeleteTrigger removes a trigger by ID. Returns ErrTriggerNotFound when
	// no record with the given ID exists.
	DeleteTrigger(ctx context.Context, id string) error

	// ListTriggers returns triggers matching the filter. An empty filter
	// returns all triggers. Results are ordered by created_at descending.
	ListTriggers(ctx context.Context, filter TriggerStoreFilter) ([]*TriggerRecord, error)

	// Close releases any resources held by the store.
	Close() error
}

// TriggerStateUpdater is an optional TriggerStore capability: it changes only the status
// and config payload of an existing record, and only while the record is still the version
// it was read as (a compare-and-swap). The record is never created, and its
// credential references, identity columns and created_at are never touched. updated_at
// becomes newUpdatedAt, or stays as it was when newUpdatedAt is zero. It returns false
// with a nil error when the record no longer exists or was changed since it was read.
type TriggerStateUpdater interface {
	UpdateTriggerState(ctx context.Context, id string, expected TriggerVersion, status string, payload []byte, newUpdatedAt time.Time) (bool, error)
}

// TriggerVersion is what a conditional write compares the stored record with.
type TriggerVersion struct {
	UpdatedAt time.Time
	// ConfigPayload is compared too unless it is nil: a write that keeps updated_at is seen
	// only by the payload it left.
	ConfigPayload []byte
}

// TriggerConditionalStorer is an optional TriggerStore capability: it writes a whole
// existing record, as StoreTrigger does, but only while the stored updated_at still
// equals expectedUpdatedAt (a compare-and-swap). The record is never created. The new
// updated_at is NextTriggerUpdatedAt of the stored value, applied atomically with the
// write, and record.UpdatedAt is set to it on success. It returns false with a nil error
// when the record no longer exists or was changed since it was read. A trigger
// manager uses it for every write of an existing trigger that is decided on a read of
// the stored record, so a change stored after that read (a revocation, a stop) is
// never overwritten from a stale copy.
type TriggerConditionalStorer interface {
	StoreTriggerIfUnchanged(ctx context.Context, record *TriggerRecord, expectedUpdatedAt time.Time) (bool, error)
}

// TriggerScheduleClaimer is an optional TriggerStore capability: it decides which
// controller node fires a due time of a schedule. A trigger has one claim, the time
// through which its due times are claimed. ClaimScheduleDue moves it to through, in one
// atomic write, when the claim is before due or there is none, and answers claimed true.
// Otherwise a node claimed due already: claimed is false and claimedThrough is the claim,
// or due when the claim could not be read. A trigger that is not stored gets no claim:
// claimed is false and claimedThrough is through, as it has no due times left.
// Times are kept to the microsecond. The claim is not part of the TriggerRecord, so no
// write of the record changes it; DeleteTrigger removes it.
type TriggerScheduleClaimer interface {
	ClaimScheduleDue(ctx context.Context, triggerID string, due, through time.Time) (claimed bool, claimedThrough time.Time, err error)
}

// TriggerInserter is an optional TriggerStore capability: it creates a record only when
// no record with its ID exists (insert-only). It never replaces an existing record of
// any tenant. It returns false with a nil error when the ID is taken. created_at and
// updated_at are set as StoreTrigger sets them for a new record, and record.UpdatedAt
// (and record.CreatedAt when zero) is set to the stored value on success.
type TriggerInserter interface {
	InsertTrigger(ctx context.Context, record *TriggerRecord) (bool, error)
}
