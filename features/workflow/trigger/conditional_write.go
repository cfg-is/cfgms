// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"errors"
	"fmt"
	"time"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Writes of an existing trigger (Epic #6490). An update, an enable or disable and a claim
// are decided on this node's copy, reconciled from the store, and write the whole
// record. Each write is conditional on the stored updated_at of the record it was
// decided on (business.TriggerConditionalStorer), so a change stored in between (a
// revocation, a fire's stop, another node's update or claim) is never overwritten from a
// stale copy: the write loses its compare, and the operation is decided once more on the
// fresh record. A claim is the one write that lifts a revocation, and only a claim
// decided on a read that already showed the revocation: a claim decided before it loses
// its compare and is decided again.

// ErrTriggerChanged: the trigger changed in the store while a write of it was being
// decided, twice in a row. The REST handlers answer it 409 with ReasonTriggerChanged.
var ErrTriggerChanged = errors.New("trigger changed while it was being written")

// ReasonTriggerChanged is the error code of a write that lost its compare twice.
const ReasonTriggerChanged = "TRIGGER_CHANGED"

// errTriggerChanged is the refusal of a write that lost its compare.
var errTriggerChanged = NewSetupError(ErrTriggerChanged, ReasonTriggerChanged,
	"the trigger changed while it was being written; reload and retry")

// revocationRule is how a write of an existing trigger treats a revocation it finds on
// the stored record at write time that its decision did not see.
type revocationRule int

const (
	// keepRevocation (update, disable): the revocation is carried forward and the
	// trigger stays inactive.
	keepRevocation revocationRule = iota
	// refuseIfRevoked (enable): the write is refused with ErrTriggerRevoked.
	refuseIfRevoked
	// liftRevocation (claim, rollback): the write replaces the record as decided.
	liftRevocation
)

// retryOnChangeLocked runs op, and once more when it lost its compare (ErrTriggerChanged):
// op reconciles this node's copy from the store first, so the second attempt is decided
// on the fresh record. A second loss is returned. Caller holds tm.mutex.
func (tm *TriggerManagerImpl) retryOnChangeLocked(op func() error) error {
	err := op()
	if errors.Is(err, ErrTriggerChanged) {
		err = op()
	}
	return err
}

// writeBase is what a write of an existing trigger is decided on: the trigger, and the
// stored updated_at the write is conditional on. fromStore marks a trigger rebuilt from
// the store record because this node's copy is not current (its reload failed, or it is
// older than the record): it holds no webhook credential values, so it is never
// registered with a handler, and a write decided on it keeps the stored credential
// references.
type writeBase struct {
	t         *Trigger
	expected  time.Time
	fromStore bool
	// rearm puts t's armed schedule back when a write over it fails or is undone
	// (keepArmedLocked).
	rearm func()
}

// decisionBaseLocked reads triggerID's stored record now and returns what a write is
// decided on: this node's copy when it is current (same updated_at, not errored), else
// the trigger rebuilt from the record. The write compares on the record's updated_at
// either way. Without a store it is this node's copy. Caller holds tm.mutex.
func (tm *TriggerManagerImpl) decisionBaseLocked(ctx context.Context, triggerID string) (writeBase, error) {
	local, known := tm.triggers[triggerID]
	if tm.triggerStore == nil {
		if !known {
			return writeBase{}, ErrTriggerNotFound
		}
		return writeBase{t: local, expected: local.UpdatedAt}, nil
	}
	record, err := tm.storedRecord(ctx, triggerID)
	if err != nil {
		return writeBase{}, err
	}
	if record == nil {
		return writeBase{}, ErrTriggerNotFound
	}
	if known && local.Status != TriggerStatusError && local.UpdatedAt.Equal(record.UpdatedAt) {
		return writeBase{t: local, expected: record.UpdatedAt}, nil
	}
	fresh, err := triggerFromRecord(record)
	if err != nil {
		return writeBase{}, fmt.Errorf("failed to read the stored trigger: %w", err)
	}
	return writeBase{t: fresh, expected: record.UpdatedAt, fromStore: true}, nil
}

// storedRecord is triggerID's stored record, nil when there is none.
func (tm *TriggerManagerImpl) storedRecord(ctx context.Context, triggerID string) (*business.TriggerRecord, error) {
	record, err := tm.triggerStore.GetTrigger(ctx, triggerID)
	if errors.Is(err, business.ErrTriggerNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read the stored trigger: %w", err)
	}
	return record, nil
}

// forgetCopyLocked drops this node's copy of triggerID from its handler and marks it
// stale, so the next reconcile reloads it, credentials included, from the store. It
// follows a write decided on a trigger rebuilt from the store. Caller holds tm.mutex.
func (tm *TriggerManagerImpl) forgetCopyLocked(ctx context.Context, triggerID string) {
	local, known := tm.triggers[triggerID]
	if !known {
		return
	}
	tm.unregisterActiveLocked(ctx, local, "failed to unregister a trigger written from the store")
	stale := *local
	stale.Status, stale.StatusReason, stale.UpdatedAt = TriggerStatusError, "", time.Time{}
	tm.triggers[triggerID] = &stale
}

// credPlan is how a write of an existing trigger sets its webhook credential
// references. write stores the trigger's credential values under fresh names (an
// update: the body decides the credentials); otherwise the references are copied from
// from, or, when from is nil, from the stored record as read at write time (an enable,
// a disable or a claim, which change no credential).
type credPlan struct {
	write bool
	from  *business.TriggerRecord
}

// writeCredentials is the credPlan of an update.
var writeCredentials = credPlan{write: true}

// keepCredentials is the credPlan of a write that changes no credential.
var keepCredentials = credPlan{}

// appliedWrite is a write of an existing trigger that applied: the stored record it
// replaced and the record written. Once the write is final the credentials prev names
// and written no longer does are deleted (dropReplacedRefs); an undo writes prev's
// references back and deletes written's new ones.
type appliedWrite struct {
	prev, written *business.TriggerRecord
}

// writeExistingLocked writes t, an existing trigger, as decided on the stored record
// whose updated_at is expected. The stored record is read at write time and a
// revocation on it is treated by rule (carryStoredRevocation); the credential
// references follow plan. With a store that offers the conditional write it applies
// only while the stored updated_at still equals expected (else errTriggerChanged); a
// store without it keeps the unconditional write, so only the revocation carry-forward
// protects a revocation there. A write that does not apply deletes the credentials it
// stored. t.UpdatedAt is set to the stored value. Caller holds tm.mutex.
func (tm *TriggerManagerImpl) writeExistingLocked(ctx context.Context, t *Trigger, expected time.Time, rule revocationRule, plan credPlan) (*appliedWrite, error) {
	if tm.triggerStore == nil {
		return &appliedWrite{}, nil
	}
	current, err := tm.storedRecord(ctx, t.ID)
	if err != nil {
		return nil, err
	}
	if err := carryStoredRevocation(current, t, rule); err != nil {
		return nil, err
	}
	record, newRefs, err := tm.triggerRecordFor(ctx, t, plan.write)
	if err != nil {
		return nil, err
	}
	if !plan.write {
		copyCredentialRefs(record, plan.from, current)
	}
	if err := tm.storeConditionally(ctx, t, record, expected); err != nil {
		tm.dropUnwrittenRefs(ctx, record, newRefs, errors.Is(err, errTriggerChanged))
		return nil, err
	}
	return &appliedWrite{prev: current, written: record}, nil
}

// dropUnwrittenRefs deletes the new credentials of a write of record that did not
// succeed: all of them when the store refused it cleanly (notApplied), otherwise (an
// error that may follow an applied write) only those the stored record, re-read, does
// not reference (dropUnreferencedRefs).
func (tm *TriggerManagerImpl) dropUnwrittenRefs(ctx context.Context, record *business.TriggerRecord, newRefs []string, notApplied bool) {
	if notApplied {
		tm.deleteTriggerSecrets(ctx, record.TenantID, newRefs)
		return
	}
	tm.dropUnreferencedRefs(ctx, record.TenantID, record.ID, newRefs)
}

// storeConditionally writes record over the stored record whose updated_at is
// expected (the store's upsert when it has no conditional write) and sets t.UpdatedAt
// to the stored value.
func (tm *TriggerManagerImpl) storeConditionally(ctx context.Context, t *Trigger, record *business.TriggerRecord, expected time.Time) error {
	cond, ok := tm.triggerStore.(business.TriggerConditionalStorer)
	if !ok {
		return tm.storeRecordMirrored(ctx, t, record)
	}
	written, err := cond.StoreTriggerIfUnchanged(ctx, record, expected)
	if err != nil {
		return err
	}
	if !written {
		return errTriggerChanged
	}
	t.UpdatedAt = record.UpdatedAt
	return nil
}

// copyCredentialRefs sets record's webhook credential references to from's, or to
// current's (the stored record) when from is nil.
func copyCredentialRefs(record, from, current *business.TriggerRecord) {
	if from == nil {
		from = current
	}
	if from == nil {
		return
	}
	record.BearerTokenRef, record.HMACSecretRef, record.APICredentialRef = from.BearerTokenRef, from.HMACSecretRef, from.APICredentialRef
	record.BasicUsernameRef, record.BasicCredentialRef = from.BasicUsernameRef, from.BasicCredentialRef
}

// carryStoredRevocation applies rule when current, t's stored record (nil when gone),
// carries a revocation t does not: an enable is refused; an update or a disable keeps
// the revocation, the inactive status and the later LastDisabledAt; a claim lifts it.
func carryStoredRevocation(current *business.TriggerRecord, t *Trigger, rule revocationRule) error {
	if rule == liftRevocation || t.Revoked() || current == nil {
		return nil
	}
	stored, err := triggerFromRecord(current)
	if err != nil {
		return fmt.Errorf("failed to read the stored trigger: %w", err)
	}
	if !stored.Revoked() {
		return nil
	}
	if rule == refuseIfRevoked {
		return errTriggerRevoked
	}
	t.Stopped, t.Status = revocationKeptBy(stored.Stopped, t.Status), TriggerStatusInactive
	if stored.LastDisabledAt.After(t.LastDisabledAt) {
		t.LastDisabledAt = stored.LastDisabledAt
	}
	return nil
}

// ErrTriggerExists: a create named an ID a stored trigger (of any tenant) already has.
// The REST create answers it with a generic 500 and no details. That still tells a
// caller who named the ID that it is taken; generated IDs are random.
var ErrTriggerExists = errors.New("trigger ID is already in use")

// insertTriggerLocked stores a new trigger insert-only (business.TriggerInserter), so a
// create never replaces a stored record this node has not loaded, whatever its tenant.
// A generated ID that is taken is replaced once with a new one (the caller's in-memory
// entry is moved); a caller-chosen ID that is taken is ErrTriggerExists. A store without
// the capability keeps the upsert. Caller holds tm.mutex.
func (tm *TriggerManagerImpl) insertTriggerLocked(ctx context.Context, t *Trigger, generatedID bool) error {
	inserter, ok := tm.triggerStore.(business.TriggerInserter)
	if tm.triggerStore == nil || !ok {
		return tm.saveTriggerToStorage(ctx, t)
	}
	for attempt := 0; attempt < 2; attempt++ {
		record, newRefs, err := tm.triggerRecordFor(ctx, t, true)
		if err != nil {
			return err
		}
		inserted, err := inserter.InsertTrigger(ctx, record)
		if err == nil && inserted {
			t.UpdatedAt = record.UpdatedAt
			return nil
		}
		// A clean refusal did not apply: its new credentials are referenced by no record.
		// The stored trigger's own credentials have other names and are untouched.
		tm.dropUnwrittenRefs(ctx, record, newRefs, err == nil)
		if err != nil {
			return err
		}
		if !generatedID {
			return ErrTriggerExists
		}
		delete(tm.triggers, t.ID)
		t.ID = tm.generateTriggerID()
		tm.triggers[t.ID] = t
	}
	return fmt.Errorf("generated trigger IDs were taken twice: %w", ErrTriggerExists)
}
