// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package agentremoval

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/google/uuid"

	"github.com/cfgis/cfgms/features/controller/commands"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	verbStewardRemove = "steward.remove"
	targetKindSteward = "steward"

	// sentResendAfter is how long a connect waits for the answer to a command.
	sentResendAfter = time.Minute
	// startedResendAfter leaves a device that said it started the time to report its
	// outcome before a connect sends the command again.
	startedResendAfter = 15 * time.Minute
	// maxSends is the number of sends after which a connect gives the removal up.
	maxSends = 10
)

// The reasons a removal waits or failed.
const (
	reasonUpgrade      = "the steward must be upgraded before it can remove itself"
	reasonOffline      = "the device is not connected"
	reasonNotSent      = "the command could not be sent"
	reasonSignature    = "the steward is locked: a person has to sign the removal"
	reasonNotConfirmed = "the device did not confirm the removal"
	reasonRetired      = "the steward may not connect"
	reasonSignAgain    = "the command did not reach the device: sign the removal again while it is connected"
)

// step is what is to be done with a removal.
type step int

const (
	stepNone step = iota
	stepSend
	stepSign   // a person has to sign
	stepGiveUp // the device confirmed none of the sends
)

// untilDue is how long a connect leaves the open removal r alone; 0 means it is
// due now.
func untilDue(r *business.StewardRemoval, now time.Time) time.Duration {
	switch r.State {
	case business.StewardRemovalSent:
		return left(r.SentAt, now, sentResendAfter)
	case business.StewardRemovalStarted:
		return max(left(r.SentAt, now, startedResendAfter), left(r.StartedAt, now, startedResendAfter))
	}
	return 0
}

// left is how long it takes until at is more than age before now, rounded up by a
// second; 0 when it is already, or at is unset.
func left(at *time.Time, now time.Time, age time.Duration) time.Duration {
	if at == nil || now.Sub(*at) > age {
		return 0
	}
	return age - now.Sub(*at) + time.Second
}

// planConnect is what a connect of the steward is to do.
//
// The limit holds only for a command that went out, never for a pending removal. A
// person's request sends whatever the count is, and starts it again.
func planConnect(record *business.StewardRecord, now time.Time) step {
	r := record.Removal
	if !r.Open() || !record.Status.MayConnect() || untilDue(r, now) > 0 {
		return stepNone
	}
	outstanding := r.State == business.StewardRemovalSent || r.State == business.StewardRemovalStarted
	switch {
	case outstanding && r.Sends >= maxSends:
		return stepGiveUp
	case record.Status != business.StewardStatusTampered:
		return stepSend
	// A locked steward's running removal stays started: a signature would not
	// change what the device does.
	case r.State == business.StewardRemovalSigning || r.State == business.StewardRemovalStarted:
		return stepNone
	}
	return stepSign
}

// planPerson is what a person's request is to do; signed says it carries a proof the
// steward accepts. Without one a locked steward's removal waits for a signature, but
// one that already runs on the device stays started, and one whose signed command just
// went out stays sent until the time for its answer is over.
func planPerson(record *business.StewardRecord, signed bool, now time.Time) step {
	switch {
	case !record.Removal.Open() || !record.Status.MayConnect():
		return stepNone
	case record.Status != business.StewardStatusTampered || signed:
		return stepSend
	case record.Removal.State == business.StewardRemovalSigning || record.Removal.State == business.StewardRemovalStarted ||
		untilDue(record.Removal, now) > 0:
		return stepNone
	}
	return stepSign
}

// attempt is one occasion to act on a removal: a person's request or a connect.
type attempt struct {
	sig Signature // empty on a connect
	// tenant is the tenant the person was authorized for; nil on a connect.
	tenant *string
	plan   func(*business.StewardRecord) step
}

// next is what is to be done with the record's removal. A steward that left the
// tenant the person was authorized for is ErrConflict.
func (a attempt) next(record *business.StewardRecord) (step, error) {
	if a.tenant != nil && record.TenantID != *a.tenant {
		return stepNone, ErrConflict
	}
	return a.plan(record), nil
}

// Request records a removal of steward asked for by sig.Principal, or takes the
// open one, and sends it when the steward is connected. The caller has verified
// sig and authorized it for steward.TenantID; a steward that is in another tenant
// by now is ErrConflict. A finished removal of a steward that may still connect is
// returned unchanged: the caller still has to retire the steward.
func (s *Service) Request(ctx context.Context, steward *business.StewardRecord, sig Signature) (*business.StewardRemoval, error) {
	if steward == nil {
		return nil, errors.New("agentremoval: no steward")
	}
	requester := Person(sig.Principal)
	if _, _, err := s.change(ctx, steward.ID, &requester, s.open(sig.Principal, steward.TenantID)); err != nil {
		return nil, err
	}
	signed := len(sig.Params) > 0
	plan := func(record *business.StewardRecord) step { return planPerson(record, signed, s.now()) }
	if _, err := s.advance(ctx, steward.ID, attempt{sig: sig, tenant: &steward.TenantID, plan: plan}); err != nil {
		if errors.Is(err, ErrConflict) {
			return nil, err
		}
		// The removal is recorded and holds why it was not sent.
		s.warn("the removal is recorded but was not sent", steward.ID, err)
	}
	// The removal is written: what follows does not depend on the caller's connection.
	return s.requested(context.WithoutCancel(ctx), steward)
}

// requested reads what a request made of the removal of steward. A steward that was
// retired or banned meanwhile keeps no open removal: one whose command was sent is
// returned as it ended, and otherwise the request is ErrRetired. A record that holds no
// removal any more is ErrConflict: a change of the device identity dropped a finished one.
func (s *Service) requested(ctx context.Context, steward *business.StewardRecord) (*business.StewardRemoval, error) {
	record, err := s.Store.GetSteward(ctx, steward.ID)
	if err == nil && record.Removal.Open() && !record.Status.MayConnect() {
		if err = s.Withdraw(ctx, steward.ID, reasonRetired, Controller()); err == nil {
			record, err = s.Store.GetSteward(ctx, steward.ID)
		}
	}
	switch {
	case err != nil:
		return nil, fmt.Errorf("agentremoval: read the steward: %w", err)
	case record.TenantID != steward.TenantID, record.Removal == nil:
		return nil, ErrConflict
	case record.Removal.State == business.StewardRemovalCancelled && !record.Status.MayConnect():
		return nil, ErrRetired
	}
	return record.Removal, nil
}

// open keeps the open removal, so that a job already running on the device is
// joined, or records a new one asked for by principal. After a failed removal the
// new one keeps its ID: the job of the failed one may still finish and report. A
// finished removal stays.
func (s *Service) open(principal, tenantID string) decision {
	return func(record *business.StewardRecord) (*business.StewardRemoval, error) {
		id, sentRevision := uuid.NewString(), int64(0)
		switch r := record.Removal; {
		case record.TenantID != tenantID:
			return nil, ErrConflict
		case !record.Status.MayConnect():
			return nil, ErrRetired
		case r.Open():
			return restarted(r), nil
		case r != nil && r.State == business.StewardRemovalFinished:
			return nil, nil
		case r != nil && r.State == business.StewardRemovalFailed && stewardremoval.ValidExecutionID(r.ID):
			id, sentRevision = r.ID, r.SentRevision
		}
		return &business.StewardRemoval{ID: id, State: business.StewardRemovalPending, SentRevision: sentRevision,
			RequestedBy: principal, RequestedAt: s.now(), TenantID: tenantID}, nil
	}
}

// restarted is the open removal r with its sends counted from zero again, or nil
// when there is nothing to reset.
func restarted(r *business.StewardRemoval) *business.StewardRemoval {
	if r.Sends == 0 {
		return nil
	}
	next := r.Clone()
	next.Sends = 0
	return next
}

// Deliver sends the open removal of a steward that connected, when it is due.
// When it is not due yet, or cannot be sent because what the steward supports is
// not known, Deliver looks again once, later.
func (s *Service) Deliver(ctx context.Context, stewardID string) error {
	wait, err := s.deliver(ctx, stewardID)
	if wait > 0 {
		s.lookAgain(stewardID, wait)
	}
	return err
}

// deliver is one look at the steward's removal; wait is after how long another one
// is of use.
func (s *Service) deliver(ctx context.Context, stewardID string) (wait time.Duration, err error) {
	record, err := s.Store.GetSteward(ctx, stewardID)
	if unknownSteward(err) {
		return 0, nil
	}
	if err != nil {
		return sentResendAfter, fmt.Errorf("agentremoval: read the steward: %w", err)
	}
	if r := record.Removal; r.Open() && record.Status.MayConnect() {
		if wait = untilDue(r, s.now()); wait > 0 {
			return wait, nil
		}
	}
	plan := func(record *business.StewardRecord) step { return planConnect(record, s.now()) }
	held, err := s.advance(ctx, stewardID, attempt{plan: plan})
	if unknownSteward(err) {
		return 0, nil
	}
	if held || err != nil {
		wait = sentResendAfter
	}
	return wait, err
}

// advance does what the attempt's plan says for the steward's removal. held
// reports a removal left waiting because what the steward supports is not known.
func (s *Service) advance(ctx context.Context, stewardID string, a attempt) (held bool, err error) {
	record, err := s.Store.GetSteward(ctx, stewardID)
	if err != nil {
		return false, fmt.Errorf("agentremoval: read the steward: %w", err)
	}
	todo, err := a.next(record)
	if err != nil {
		return false, err
	}
	switch todo {
	case stepSign:
		return false, s.settle(ctx, stewardID, a, stepSign, waitForSignature)
	case stepGiveUp:
		return false, s.settle(ctx, stewardID, a, stepGiveUp, s.giveUp)
	case stepSend:
		return s.send(ctx, record, a)
	}
	return false, nil
}

// settle writes what edit makes of the removal while the plan still says want.
func (s *Service) settle(ctx context.Context, stewardID string, a attempt, want step,
	edit func(*business.StewardRemoval)) error {
	actor := Controller()
	_, _, err := s.change(ctx, stewardID, &actor, func(record *business.StewardRecord) (*business.StewardRemoval, error) {
		if todo, err := a.next(record); err != nil || todo != want {
			return nil, err
		}
		next := record.Removal.Clone()
		edit(next)
		return next, nil
	})
	return err
}

func waitForSignature(r *business.StewardRemoval) {
	r.State, r.Reason = business.StewardRemovalSigning, reasonSignature
}

func (s *Service) giveUp(r *business.StewardRemoval) {
	now := s.now()
	r.State, r.Reason, r.EndedAt = business.StewardRemovalFailed, reasonNotConfirmed, &now
}

// send claims the next send of the removal and publishes the command. The claim
// is written first, so that two nodes do not send for the same connect. It is not
// audited: the send is, once the command went out.
func (s *Service) send(ctx context.Context, record *business.StewardRecord, a attempt) (held bool, err error) {
	supported, known, cause := s.support(ctx, record)
	if !supported {
		if cause != nil {
			s.warn("what the steward supports is not known; the removal waits", record.ID, cause)
		}
		return !known, s.hold(ctx, record.ID, a, known)
	}
	var before *business.StewardRemoval
	claimed, applied, err := s.change(ctx, record.ID, nil, func(current *business.StewardRecord) (*business.StewardRemoval, error) {
		if todo, err := a.next(current); err != nil || todo != stepSend {
			return nil, err
		}
		before = current.Removal
		return s.claim(before), nil
	})
	if err != nil || !applied {
		return false, err
	}
	err = s.publish(ctx, claimed, a.sig)
	if err == nil || errors.Is(err, controlplaneInterfaces.ErrDeliveryOutcomeUnknown) {
		if claimed.Removal.State != before.State {
			s.audit(ctx, claimed, Controller())
		}
		return false, nil
	}
	return false, s.unsend(ctx, claimed, before, len(a.sig.Params) > 0, err)
}

// claim is r with one more send. A started removal stays started.
func (s *Service) claim(r *business.StewardRemoval) *business.StewardRemoval {
	next := r.Clone()
	now := s.now()
	next.Sends++
	// The store gives the claim the next revision, which names the command.
	next.SentAt, next.SentRevision, next.Reason = &now, r.Revision+1, ""
	if next.State != business.StewardRemovalStarted {
		next.State = business.StewardRemovalSent
	}
	return next
}

// support reports whether the steward can remove itself, and whether that is
// known. cause is why it could not be asked, unless it is just not connected.
func (s *Service) support(ctx context.Context, record *business.StewardRecord) (supported, known bool, cause error) {
	ok, err := s.Features.SupportsFeature(ctx, record.ID, controlplaneTypes.FeatureRemoteRemoval)
	if err == nil {
		return ok, true, nil
	}
	if !errors.Is(err, commands.ErrNoStewardConnection) {
		return false, false, err
	}
	// Another node may hold the connection, and the publisher reaches it there.
	caps := record.Capabilities
	if caps == nil || caps.State != business.StewardCapabilityDeclared {
		return false, false, nil
	}
	return slices.Contains(caps.Features, controlplaneTypes.FeatureRemoteRemoval), true, nil
}

// hold leaves a removal that was not sent waiting. Its reason says that the steward must
// be upgraded, or that a locked one's signature must be made again while it is connected.
// It is empty when neither is known.
func (s *Service) hold(ctx context.Context, stewardID string, a attempt, known bool) error {
	actor := Controller()
	_, _, err := s.change(ctx, stewardID, &actor, func(record *business.StewardRecord) (*business.StewardRemoval, error) {
		todo, err := a.next(record)
		if err != nil || todo != stepSend || record.Removal.State == business.StewardRemovalSent ||
			record.Removal.State == business.StewardRemovalStarted {
			return nil, err
		}
		next := record.Removal.Clone()
		next.State = unsentState(record)
		switch {
		case known:
			next.Reason = reasonUpgrade
		case record.Status == business.StewardStatusTampered:
			next.Reason = reasonSignAgain
		default:
			next.Reason = ""
		}
		if next.State == record.Removal.State && next.Reason == record.Removal.Reason {
			return nil, nil
		}
		return next, nil
	})
	return err
}

// unsentState is where a removal of the steward waits. A signature made now would
// be too old at a locked steward's next connect.
func unsentState(record *business.StewardRecord) business.StewardRemovalState {
	if record.Status == business.StewardStatusTampered {
		return business.StewardRemovalSigning
	}
	return business.StewardRemovalPending
}

// publish sends the command of the claimed removal. Only a locked steward gets the
// proof, and only a person's signature gets the operator marker.
func (s *Service) publish(ctx context.Context, record *business.StewardRecord, sig Signature) error {
	removal := record.Removal
	params := map[string]interface{}{
		"execution_id": removal.ID,
		"verb":         verbStewardRemove,
		"target":       map[string]string{"kind": targetKindSteward, "name": record.ID},
		"parameters":   map[string]string{},
	}
	if record.Status == business.StewardStatusTampered && len(sig.Params) > 0 {
		for key, value := range sig.Params {
			if _, fixed := params[key]; !fixed {
				params[key] = value
			}
		}
		ctx = commands.NewOperatorOrigin(ctx, sig.Principal)
	}
	// The revision makes the ID of each send another one: the steward drops a repeated ID.
	commandID := removal.ID + "." + strconv.FormatInt(removal.Revision, 10)
	return s.Publisher.PublishCommandWithID(ctx, commandID, record.ID, controlplaneTypes.CommandStewardAction, params)
}

// unsend takes back the claim of a command that was not sent, unless the removal
// changed since. A removal that waited before the claim waits again; one that was sent
// or started keeps that state. It keeps when a command was sent before. It returns cause unless the steward was
// just not connected.
func (s *Service) unsend(ctx context.Context, claimed *business.StewardRecord, before *business.StewardRemoval,
	signed bool, cause error) error {
	reason, cause := notSent(claimed, signed, cause)
	revision := claimed.Removal.Revision
	// The claim is taken back even when the caller's context has ended.
	ctx = context.WithoutCancel(ctx)
	record, applied, err := s.change(ctx, claimed.ID, nil, func(record *business.StewardRecord) (*business.StewardRemoval, error) {
		r := record.Removal
		if r == nil || r.Revision != revision || r.ID != before.ID {
			return nil, nil
		}
		next := r.Clone()
		next.SentAt, next.SentRevision, next.Reason = before.SentAt, before.SentRevision, reason
		next.Sends = before.Sends // only a send counts towards maxSends
		if before.State != business.StewardRemovalSent && before.State != business.StewardRemovalStarted {
			next.State = unsentState(record)
		}
		return next, nil
	})
	if applied && record.Removal.State != before.State {
		s.audit(ctx, record, Controller())
	}
	return errors.Join(cause, err)
}

// notSent is the reason of a removal whose command was not sent for cause, and the
// error to report.
func notSent(record *business.StewardRecord, signed bool, cause error) (string, error) {
	switch {
	case errors.Is(cause, controlplaneInterfaces.ErrStewardNotConnected):
		if signed && record.Status == business.StewardStatusTampered {
			return reasonSignAgain, nil
		}
		return reasonOffline, nil
	case errors.Is(cause, commands.ErrCommandTypeUnsupportedByPeer):
		return reasonUpgrade, cause
	}
	return reasonNotSent, cause
}

func (s *Service) warn(message, stewardID string, err error) {
	if s.Logger == nil {
		return
	}
	s.Logger.Warn(message,
		"steward_id", logging.SanitizeLogValue(stewardID),
		"error", logging.SanitizeLogValue(err.Error()))
}
