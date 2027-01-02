// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package business

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/stewardremoval"
)

// StewardRemovalState says how far a requested removal of the agent is.
type StewardRemovalState string

// The known states.
const (
	// StewardRemovalPending means no command is known to have reached the steward. Reason
	// says why, when that is known.
	StewardRemovalPending StewardRemovalState = "pending"
	// StewardRemovalSigning means the steward is locked: a person has to sign.
	StewardRemovalSigning   StewardRemovalState = "waiting_signature"
	StewardRemovalSent      StewardRemovalState = "sent"
	StewardRemovalStarted   StewardRemovalState = "started"
	StewardRemovalFinished  StewardRemovalState = "finished"
	StewardRemovalFailed    StewardRemovalState = "failed"
	StewardRemovalCancelled StewardRemovalState = "cancelled"
)

const (
	stewardRemovalUnreadable = "the stored state could not be read"
	stewardRemovalMoved      = "the steward was moved to another tenant"
	stewardRemovalRebound    = "the steward's device identity was changed"
	// stewardRemovalUnknownOutcome ends the reason of a removal that ended after a
	// command for it was sent.
	stewardRemovalUnknownOutcome = "; what happened on the device is not known"
)

// StewardRemoval is the state of a requested removal of the agent.
type StewardRemoval struct {
	// ID is the execution id of the request (stewardremoval.ValidExecutionID).
	ID    string              `json:"id"`
	State StewardRemovalState `json:"state"`
	// Revision is set by the store and grows by one with every write.
	Revision    int64     `json:"revision"`
	RequestedBy string    `json:"requested_by,omitempty"`
	RequestedAt time.Time `json:"requested_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	// Sends counts how often the command was sent.
	Sends  int        `json:"sends,omitempty"`
	SentAt *time.Time `json:"sent_at,omitempty"`
	// SentRevision is the revision in the ID of the last command that was sent with
	// this removal ID. A request that keeps the ID of a failed removal keeps it too.
	SentRevision int64      `json:"sent_revision,omitempty"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	EndedAt      *time.Time `json:"ended_at,omitempty"`
	// Reason says why the removal failed or waits.
	Reason string `json:"reason,omitempty"`
	// Left holds notes of what stays on the device.
	Left []string `json:"left,omitempty"`
	// TenantID is the steward's tenant when the store wrote the removal; it is set
	// by the store. Only that tenant reads the request's text (ForTenant).
	TenantID string `json:"tenant_id,omitempty"`
}

// known reports whether s is one of the defined states.
func (s StewardRemovalState) known() bool {
	switch s {
	case StewardRemovalPending, StewardRemovalSigning, StewardRemovalSent, StewardRemovalStarted,
		StewardRemovalFinished, StewardRemovalFailed, StewardRemovalCancelled:
		return true
	}
	return false
}

// unsent reports whether no command for the removal has gone to the steward yet.
func (s StewardRemovalState) unsent() bool {
	return s == StewardRemovalPending || s == StewardRemovalSigning
}

// Open reports whether the removal has not ended. A nil receiver is not open.
func (r *StewardRemoval) Open() bool {
	return r != nil && (r.State.unsent() || r.State == StewardRemovalSent || r.State == StewardRemovalStarted)
}

// CommandSent reports whether a command was ever sent for this request.
func (r *StewardRemoval) CommandSent() bool { return r != nil && r.SentAt != nil }

// EndedByIdentityOrTenant reports whether a tenant move (Moved) or a change of the
// steward's identity (Rebound) ended the removal, and not a report or a person.
func (r *StewardRemoval) EndedByIdentityOrTenant() bool {
	return r != nil && !r.Open() &&
		(strings.HasPrefix(r.Reason, stewardRemovalMoved) || r.Reason == stewardRemovalRebound)
}

// Interrupted returns the removal as it ends at the time at when something other
// than the device's report ends it, for the given cause: cancelled when no command
// with its ID was ever sent, and otherwise failed, because the outcome on the device
// is not known. It returns a copy of a removal that is not open, and nil for nil.
func (r *StewardRemoval) Interrupted(cause string, at time.Time) *StewardRemoval {
	out := r.Clone()
	if !out.Open() {
		return out
	}
	out.State, out.EndedAt = StewardRemovalCancelled, &at
	limit, suffix := stewardremoval.MaxReasonBytes, ""
	if out.CommandSent() || out.SentRevision != 0 {
		out.State, suffix = StewardRemovalFailed, stewardRemovalUnknownOutcome
		limit -= len(suffix)
	}
	out.Reason = stewardremoval.CleanText(cause, limit) + suffix
	return out
}

// Rebound returns the removal to store when the steward's identity moves to another
// machine or key, as the next revision. A removal that is open or failed ends as
// cancelled, also after a send: a report must not retire the machine that now holds
// the identity. A cancelled one stays. A finished one, and nil, give nil.
func (r *StewardRemoval) Rebound(now time.Time) *StewardRemoval {
	if r == nil || r.State == StewardRemovalFinished {
		return nil
	}
	out := r.Clone()
	if out.State != StewardRemovalCancelled {
		out.State, out.Reason, out.EndedAt = StewardRemovalCancelled, stewardRemovalRebound, &now
	}
	out.Revision++
	out.UpdatedAt = now
	return out
}

// Clone returns a deep copy of the removal, or nil for a nil receiver.
func (r *StewardRemoval) Clone() *StewardRemoval {
	if r == nil {
		return nil
	}
	out := *r
	out.SentAt = cloneTime(r.SentAt)
	out.StartedAt = cloneTime(r.StartedAt)
	out.EndedAt = cloneTime(r.EndedAt)
	out.Left = append([]string(nil), r.Left...)
	return &out
}

func cloneTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	c := *t
	return &c
}

// Validate checks the state, the id and the limits of the text, which are those of
// a removal report (stewardremoval). The errors carry no value of the removal.
func (r *StewardRemoval) Validate() error {
	switch {
	case r == nil:
		return errors.New("steward removal: missing")
	case !r.State.known():
		return errors.New("steward removal: unknown state")
	case !stewardremoval.ValidExecutionID(r.ID):
		return errors.New("steward removal: invalid id")
	case !validRemovalText(r.Reason, stewardremoval.MaxReasonBytes):
		return errors.New("steward removal: invalid reason")
	}
	return validRemovalNotes(r.Left)
}

func validRemovalNotes(notes []string) error {
	if len(notes) > stewardremoval.MaxLeftNotes {
		return errors.New("steward removal: too many notes")
	}
	for _, note := range notes {
		if !validRemovalText(note, stewardremoval.MaxLeftBytes) {
			return errors.New("steward removal: invalid note")
		}
	}
	return nil
}

// validRemovalText reports whether s fits a report unchanged.
func validRemovalText(s string, limit int) bool {
	return stewardremoval.CleanText(s, limit) == s
}

// ForTenant returns the stored removal as tenantID, the steward's tenant, reads it.
//
// A removal with an unknown state or no revision reads as a failed one, so that a
// new request can replace it; it keeps the stored revision, or has revision 1. A
// removal stored under another tenant reads without that tenant's text, and as
// ended when it was open (Interrupted). UpdateStewardTenant has done that already,
// except in a move made by a controller version that does not know removals.
func (r *StewardRemoval) ForTenant(tenantID string) *StewardRemoval {
	switch {
	case r == nil:
		return nil
	case !r.State.known() || r.Revision < 1:
		return &StewardRemoval{State: StewardRemovalFailed, Reason: stewardRemovalUnreadable,
			Revision: max(r.Revision, 1), TenantID: tenantID}
	case r.TenantID != tenantID:
		return r.handedOver(tenantID, r.UpdatedAt)
	}
	return r
}

// handedOver returns the removal as the tenant tenantID gets it at the time at:
// without who asked, why and what stays, and ended when it was open (Interrupted).
func (r *StewardRemoval) handedOver(tenantID string, at time.Time) *StewardRemoval {
	out := r.Clone()
	out.RequestedBy, out.Reason, out.Left, out.TenantID = "", "", nil, tenantID
	return out.Interrupted(stewardRemovalMoved, at)
}

// Moved returns the removal to store when the steward moves to tenantID, as the
// next revision; nil for a nil receiver.
func (r *StewardRemoval) Moved(tenantID string, now time.Time) *StewardRemoval {
	if r == nil {
		return nil
	}
	out := r.handedOver(tenantID, now)
	out.Revision++
	out.UpdatedAt = now
	return out
}

// NextStewardRemoval is the compare-and-set step of CompareAndSetRemoval. existing
// is the removal of a steward of tenantID, or nil. When its revision is
// expectRevision (0 for nil), and next names no other tenant than tenantID, it
// returns the removal to store, with the next revision, and applied=true; otherwise
// existing and applied=false. An invalid next is an error.
func NextStewardRemoval(existing *StewardRemoval, tenantID string, expectRevision int64, next StewardRemoval) (stored *StewardRemoval, applied bool, err error) {
	if err := next.Validate(); err != nil {
		return nil, false, err
	}
	var revision int64
	if existing != nil {
		revision = existing.Revision
	}
	// A steward without a removal has revision 0 in every tenant.
	if revision != expectRevision || (next.TenantID != "" && next.TenantID != tenantID) {
		return existing, false, nil
	}
	stored = next.Clone()
	stored.Revision, stored.TenantID = revision+1, tenantID
	return stored, true, nil
}

// ApplyStewardRemoval is NextStewardRemoval for the providers that store the
// removal as JSON: applied=false means the stored value must stay unchanged.
func ApplyStewardRemoval(existingJSON, tenantID string, expectRevision int64, next StewardRemoval) (encoded string, stored *StewardRemoval, applied bool, err error) {
	stored, applied, err = NextStewardRemoval(DecodeStewardRemoval(existingJSON, tenantID), tenantID, expectRevision, next)
	if err != nil || !applied {
		return "", stored, false, err
	}
	encoded, err = EncodeStewardRemoval(stored)
	if err != nil {
		return "", nil, false, err
	}
	return encoded, stored, true, nil
}

// MovedStewardRemoval is the stored value of existingJSON after the steward moved
// to tenantID (StewardRemoval.Moved).
func MovedStewardRemoval(existingJSON, tenantID string, now time.Time) (string, error) {
	r := parseStewardRemoval(existingJSON)
	if r != nil {
		r = r.ForTenant(r.TenantID) // as its own tenant reads it, so that Moved hands it over once
	}
	return EncodeStewardRemoval(r.Moved(tenantID, now))
}

// ReboundStewardRemoval is the stored value of existingJSON, the removal of a
// steward of tenantID, after its identity was rebound (StewardRemoval.Rebound).
func ReboundStewardRemoval(existingJSON, tenantID string, now time.Time) (string, error) {
	return EncodeStewardRemoval(DecodeStewardRemoval(existingJSON, tenantID).Rebound(now))
}

// EncodeStewardRemoval serialises a removal as JSON for the SQL providers; nil is
// stored as "" (absent).
func EncodeStewardRemoval(r *StewardRemoval) (string, error) {
	if r == nil {
		return "", nil
	}
	b, err := json.Marshal(r)
	if err != nil {
		return "", fmt.Errorf("failed to encode steward removal: %w", err)
	}
	return string(b), nil
}

// DecodeStewardRemoval parses the stored JSON of a steward of tenantID (ForTenant);
// "" is absent (nil).
func DecodeStewardRemoval(s, tenantID string) *StewardRemoval {
	return parseStewardRemoval(s).ForTenant(tenantID)
}

// parseStewardRemoval parses the stored JSON; "" is nil. A value that cannot be
// parsed keeps only its revision, when that could be read.
func parseStewardRemoval(s string) *StewardRemoval {
	if s == "" {
		return nil
	}
	var r StewardRemoval
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		return &StewardRemoval{Revision: r.Revision}
	}
	return &r
}

// RegisteredStewardRemoval returns the removal a store writes for a new record
// (RegisterSteward, ImportSteward): a copy of the one record carries, bound to the
// record's tenant when it names none.
func RegisteredStewardRemoval(record *StewardRecord) *StewardRemoval {
	out := record.Removal.Clone()
	if out == nil {
		return nil
	}
	if out.TenantID == "" {
		out.TenantID = record.TenantID
	}
	out.Revision = max(out.Revision, 1)
	return out
}

// EncodeRegisteredSteward returns the values that a new record gets in the
// last_run and removal columns of the SQL providers.
func EncodeRegisteredSteward(record *StewardRecord) (lastRun, removal string, err error) {
	if lastRun, err = EncodeStewardRun(record.LastRun); err != nil {
		return "", "", err
	}
	if removal, err = EncodeStewardRemoval(RegisteredStewardRemoval(record)); err != nil {
		return "", "", err
	}
	return lastRun, removal, nil
}
