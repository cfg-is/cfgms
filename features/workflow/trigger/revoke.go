// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"errors"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Revoking what a person set up (Epic #6490). A change to a person's access (account
// disabled or deleted, a permission or role removed) leaves the triggers and schedules
// they own running: they stay the owner. An administrator who changes or removes that
// access may also revoke what the person set up: every trigger whose stored Owner is the
// account is stopped with StopReasonOwnerAccessRevoked. A revoked trigger stays inactive
// through an enable (refused, ErrTriggerRevoked), an update and a disable; only a claim,
// a person's full set-up, makes it active again under the claimant.

// StopReasonOwnerAccessRevoked is the stop reason of a trigger an administrator revoked
// together with its owner's access (RevokeTriggersOwnedBy).
const StopReasonOwnerAccessRevoked = "owner_access_revoked"

// Outcomes of one trigger in RevokeTriggersOwnedBy.
const (
	// RevokeOutcomeRevoked: this call revoked the trigger.
	RevokeOutcomeRevoked = "revoked"
	// RevokeOutcomeAlreadyRevoked: the trigger was revoked before; it is left as it is.
	RevokeOutcomeAlreadyRevoked = "already_revoked"
	// RevokeOutcomeNotOwned: when it was written, the stored trigger no longer had the
	// owner (claimed by someone else) or no longer existed; it is not revoked.
	RevokeOutcomeNotOwned = "not_owned"
	// RevokeOutcomeFailed: the trigger could not be revoked (a store error, or the record
	// kept changing).
	RevokeOutcomeFailed = "failed"
	// RevokeOutcomeUnreadable: a stored trigger record could not be decoded, so whether
	// it is the owner's is not known and it is not revoked. This node does not fire such
	// a record either, but the revocation is incomplete: a node that can decode it, or
	// this one once it can, still fires it.
	RevokeOutcomeUnreadable = "unreadable"
)

// ErrTriggerRevoked refuses to enable a trigger whose set-up was revoked: a person must
// claim it. The REST handlers answer it 409 with ReasonTriggerRevoked.
var ErrTriggerRevoked = errors.New("trigger set-up was revoked")

// ReasonTriggerRevoked is the error code and audit reason of an enable refused because
// the trigger's set-up was revoked.
const ReasonTriggerRevoked = "TRIGGER_REVOKED"

// errTriggerRevoked is the refusal of an enable of a revoked trigger.
var errTriggerRevoked = NewSetupError(ErrTriggerRevoked, ReasonTriggerRevoked,
	"this trigger's set-up was revoked with its owner's access; a person must claim it to resume it")

// errRevokeUnsupported: the store cannot write a trigger's state conditionally, so a
// revocation could only be written from this node's copy, which may be stale.
var errRevokeUnsupported = errors.New("trigger store cannot update a record conditionally")

// Revoked reports whether t's set-up was revoked with its owner's access.
func (t *Trigger) Revoked() bool {
	return t.Stopped != nil && t.Stopped.Reason == StopReasonOwnerAccessRevoked
}

// OwnerRevocation is the outcome of RevokeTriggersOwnedBy for one trigger.
type OwnerRevocation struct {
	TriggerID string
	TenantID  string
	Name      string
	// Outcome is one of the RevokeOutcome* values.
	Outcome string
}

// OwnerSetUp is what the controller asks the trigger manager about a person's set-up:
// the triggers an account owns, and revoking them. Both read the durable store.
type OwnerSetUp interface {
	TriggersOwnedBy(ctx context.Context, ownerID string) ([]*Trigger, error)
	RevokeTriggersOwnedBy(ctx context.Context, ownerID, by string) ([]OwnerRevocation, error)
}

// TriggersOwnedBy returns a copy of every trigger, in every tenant, whose stored Owner is
// ownerID, read from the durable store (this node's copies for a manager without
// persistence). A stored record that cannot be decoded is logged and left out.
func (tm *TriggerManagerImpl) TriggersOwnedBy(ctx context.Context, ownerID string) ([]*Trigger, error) {
	owned, _, err := tm.ownedBy(ctx, ownerID)
	return owned, err
}

// ownedBy is TriggersOwnedBy that also returns the stored records that could not be
// decoded (each logged), whose owner is not known.
func (tm *TriggerManagerImpl) ownedBy(ctx context.Context, ownerID string) ([]*Trigger, []*business.TriggerRecord, error) {
	if ownerID == "" {
		return nil, nil, nil
	}
	tm.mutex.RLock()
	store := tm.triggerStore
	tm.mutex.RUnlock()
	if store == nil {
		return tm.inMemoryOwnedBy(ownerID), nil, nil
	}
	records, err := store.ListTriggers(ctx, business.TriggerStoreFilter{})
	if err != nil {
		return nil, nil, err
	}
	var out []*Trigger
	var unreadable []*business.TriggerRecord
	for _, record := range records {
		t, err := triggerFromRecord(record)
		if err != nil {
			tm.logger.WarnCtx(ctx, "Stored trigger could not be decoded while listing an owner's triggers",
				"trigger_id", logging.RedactedID(record.ID), "error", logging.SanitizeLogValue(err.Error()))
			unreadable = append(unreadable, record)
			continue
		}
		if t.Owner == ownerID {
			out = append(out, t)
		}
	}
	return out, unreadable, nil
}

// inMemoryOwnedBy is TriggersOwnedBy for a manager without persistence.
func (tm *TriggerManagerImpl) inMemoryOwnedBy(ownerID string) []*Trigger {
	tm.mutex.RLock()
	defer tm.mutex.RUnlock()
	var out []*Trigger
	for _, t := range tm.triggers {
		if t.Owner == ownerID {
			c := *t
			out = append(out, &c)
		}
	}
	return out
}

// RevokeTriggersOwnedBy revokes every trigger ownerID owns, in every tenant, for by, the
// administrator's principal: each becomes inactive with Stopped = {owner_access_revoked,
// now, by} and LastDisabledAt now (a run it started ends at its next step), and is
// unregistered from its handler. Each is written through the conditional store update a
// fire's stop uses, applied only while the stored trigger still has ownerID as its owner
// and is not revoked already, so a trigger claimed by someone else in between, or deleted,
// is not touched. Each trigger is audited as trigger.revoke under its tenant. A stored
// record that could not be decoded is reported RevokeOutcomeUnreadable. An error is
// returned only when the owner's triggers could not be listed.
func (tm *TriggerManagerImpl) RevokeTriggersOwnedBy(ctx context.Context, ownerID, by string) ([]OwnerRevocation, error) {
	owned, unreadable, err := tm.ownedBy(ctx, ownerID)
	if err != nil {
		return nil, err
	}
	out := make([]OwnerRevocation, 0, len(owned)+len(unreadable))
	for _, record := range unreadable {
		out = append(out, OwnerRevocation{TriggerID: record.ID, TenantID: record.TenantID, Outcome: RevokeOutcomeUnreadable})
	}
	for _, t := range owned {
		outcome, written := tm.revokeOne(ctx, t.ID, ownerID, by)
		if written != nil {
			t = written
		}
		tm.auditRevocation(ctx, t, outcome)
		out = append(out, OwnerRevocation{TriggerID: t.ID, TenantID: t.TenantID, Name: t.Name, Outcome: outcome})
	}
	return out, nil
}

// revokeOne revokes triggerID for ownerID and returns the outcome and, when revoked, the
// trigger as written.
func (tm *TriggerManagerImpl) revokeOne(ctx context.Context, triggerID, ownerID, by string) (string, *Trigger) {
	stop := &StopRecord{Reason: StopReasonOwnerAccessRevoked, At: time.Now().UTC(), By: by, DecidedOwner: ownerID}
	outcome := RevokeOutcomeNotOwned
	apply := func(stored *Trigger) (bool, bool) {
		if stored.Revoked() && stored.Owner == ownerID {
			outcome = RevokeOutcomeAlreadyRevoked
			return false, false
		}
		if !applyStop(stored, stop) {
			outcome = RevokeOutcomeNotOwned
			return false, false
		}
		outcome = RevokeOutcomeRevoked
		return true, true
	}
	written, err := tm.applyStoredOrInMemory(ctx, triggerID, apply)
	if err != nil {
		tm.logger.WarnCtx(ctx, "Trigger could not be revoked with its owner's access",
			"trigger_id", logging.RedactedID(triggerID), "error", logging.SanitizeLogValue(err.Error()))
		return RevokeOutcomeFailed, nil
	}
	return outcome, written
}

// applyStoredOrInMemory runs apply through updateStoredState, or on this node's copy for
// a manager without persistence. A store without the conditional update is refused
// (errRevokeUnsupported): nothing is written from this node's copy.
func (tm *TriggerManagerImpl) applyStoredOrInMemory(ctx context.Context, triggerID string, apply stateApply) (*Trigger, error) {
	tm.mutex.RLock()
	store := tm.triggerStore
	tm.mutex.RUnlock()
	if store == nil {
		tm.mutex.Lock()
		defer tm.mutex.Unlock()
		written, _ := tm.applyInMemoryLocked(ctx, triggerID, apply)
		return written, nil
	}
	updater, ok := store.(business.TriggerStateUpdater)
	if !ok {
		return nil, errRevokeUnsupported
	}
	written, _, err := tm.updateStoredState(ctx, store, updater, triggerID, apply)
	return written, err
}

// auditRevocation records trigger.revoke for t: success when this call revoked it, a
// failure naming the outcome otherwise. An already revoked trigger is not audited again.
func (tm *TriggerManagerImpl) auditRevocation(ctx context.Context, t *Trigger, outcome string) {
	if outcome == RevokeOutcomeAlreadyRevoked {
		return
	}
	tm.mutex.RLock()
	auditor := tm.setupAuditor
	tm.mutex.RUnlock()
	ev := SetupAuditEvent{Action: "trigger.revoke", Trigger: t, Result: SetupAuditFailure, Reason: outcome}
	if outcome == RevokeOutcomeRevoked {
		ev.Result, ev.Reason, ev.Settled = SetupAuditSuccess, StopReasonOwnerAccessRevoked, true
	}
	tm.recordSetupEvent(ctx, auditor, ev)
}

// keptRevocation is the stop an enable, disable or update carries over from existing:
// a revocation stays until a claim; any other stop is cleared.
func keptRevocation(existing *Trigger) *StopRecord {
	if existing.Revoked() {
		return existing.Stopped
	}
	return nil
}

// keepRevokedInactive keeps an update of a revoked trigger inactive and revoked: only a
// claim re-activates it. An update that asks for inactive is a disable (revocationKeptBy).
func keepRevokedInactive(next, existing *Trigger) {
	next.Stopped = revocationKeptBy(keptRevocation(existing), next.Status)
	if next.Stopped != nil {
		next.Status = TriggerStatusInactive
	}
}

// revocationKeptBy is the revocation stop a write keeps when it asks for status: a write
// that disables the trigger makes the disable the reason it is inactive, so a later
// claim leaves it disabled (ResumeActive false). nil stays nil; the stop is copied.
func revocationKeptBy(stop *StopRecord, status TriggerStatus) *StopRecord {
	if stop == nil {
		return nil
	}
	kept := *stop
	if status != TriggerStatusActive {
		kept.ResumeActive = false
	}
	return &kept
}
