// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package agentremoval

import (
	"context"
	"slices"
	"strconv"
	"strings"

	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// The result codes of a steward action that the removal reads.
const (
	resultOK          = "ok"
	resultUnsupported = "unsupported"
	resultFailed      = "failed"
)

const (
	reasonRefused   = "the device refused the command"
	reasonNoRemoval = "the device could not start the removal"
)

// answer is what a steward's event says about a removal command.
type answer struct {
	executionID string
	commandID   string // the removal ID in a command ID of the form "<ID>.<revision>"
	revision    int64  // the revision in that command ID, or 0
	refused     bool
	code        string
	reason      string
}

func (a answer) names(id string) bool { return a.executionID == id || a.commandID == id }

// readAnswer reads an event that can be about a removal. Every script completion
// of the fleet comes here, so it looks at the event's shape only.
func readAnswer(event *controlplaneTypes.Event) (answer, bool) {
	if event == nil || event.StewardID == "" ||
		(event.Type != controlplaneTypes.EventScriptCompleted && event.Type != controlplaneTypes.EventCommandFailed) {
		return answer{}, false
	}
	text := func(key string) string {
		v, _ := event.Details[key].(string)
		return v
	}
	removalID, revision := removalOfCommand(event.CommandID)
	a := answer{
		executionID: text("execution_id"),
		commandID:   removalID,
		revision:    revision,
		refused:     event.Type == controlplaneTypes.EventCommandFailed,
		code:        text("result_code"),
		reason:      text("reason"),
	}
	if a.refused {
		a.reason = text("error")
	}
	return a, a.commandID != "" || text("verb") == verbStewardRemove
}

// removalOfCommand returns the removal ID and the revision of a command ID
// "<ID>.<revision>", or "" and 0.
func removalOfCommand(commandID string) (string, int64) {
	id, text, found := strings.Cut(commandID, ".")
	if !found || !stewardremoval.ValidExecutionID(id) {
		return "", 0
	}
	revision, err := strconv.ParseUint(text, 10, 63)
	if err != nil {
		return "", 0
	}
	return id, int64(revision)
}

// failure reports whether the answer would end or send back the removal.
func (a answer) failure() bool {
	return a.refused || a.code == resultUnsupported || a.code == resultFailed
}

// outdated reports whether a is the failure of a command before the last one that
// was sent for r, or of one for an earlier request with the same ID. An answer that
// names no revision is taken as current.
func (a answer) outdated(r *business.StewardRemoval) bool {
	return a.failure() && a.commandID == r.ID && a.revision != 0 &&
		(a.revision < r.SentRevision || !r.CommandSent())
}

// HandleEvent records what a steward answered to the command. The transport
// authenticates event.StewardID; the ids are not, so they are only compared with
// the removal of that steward.
func (s *Service) HandleEvent(ctx context.Context, event *controlplaneTypes.Event) error {
	a, ok := readAnswer(event)
	if !ok {
		return nil
	}
	device := Device(event.StewardID)
	_, _, err := s.change(ctx, event.StewardID, &device, func(record *business.StewardRecord) (*business.StewardRemoval, error) {
		if r := record.Removal; !r.Open() || !a.names(r.ID) || a.outdated(r) {
			return nil, nil
		}
		if a.refused {
			return s.refused(record, a), nil
		}
		return s.answered(record.Removal, a), nil
	})
	if unknownSteward(err) {
		return nil
	}
	return err
}

// refused is the removal after the steward refused a command. A refusal says
// nothing about a job that already started, so it changes no started removal.
func (s *Service) refused(record *business.StewardRecord, a answer) *business.StewardRemoval {
	r := record.Removal
	switch {
	case r.State == business.StewardRemovalStarted:
		return nil
	case record.Status != business.StewardStatusTampered:
		return s.failed(r, a.reason, reasonRefused)
	case r.State == business.StewardRemovalSigning:
		return nil
	}
	next := r.Clone()
	waitForSignature(next)
	return next
}

// answered is the removal after the steward ran the command, or nil.
func (s *Service) answered(r *business.StewardRemoval, a answer) *business.StewardRemoval {
	switch a.code {
	case resultUnsupported, resultFailed:
		return s.failed(r, a.reason, reasonNoRemoval)
	case resultOK:
		if r.State == business.StewardRemovalStarted {
			return nil
		}
		next := r.Clone()
		now := s.now()
		next.State, next.StartedAt, next.Reason = business.StewardRemovalStarted, &now, ""
		if next.SentAt == nil {
			// Taken back as not sent, and answered all the same.
			next.SentAt, next.SentRevision = &now, max(a.revision, r.SentRevision, 1)
		}
		return next
	}
	return nil
}

// failed is r ended with the steward's reason, or with fallback when it gave none.
func (s *Service) failed(r *business.StewardRemoval, reason, fallback string) *business.StewardRemoval {
	next := r.Clone()
	now := s.now()
	next.State, next.EndedAt = business.StewardRemovalFailed, &now
	if next.Reason = stewardremoval.CleanText(reason, stewardremoval.MaxReasonBytes); next.Reason == "" {
		next.Reason = fallback
	}
	return next
}

// Report records the outcome the removal job of stewardID reports and returns
// the stored removal. A report for another removal, or for a cancelled one, is
// ErrUnknownRemoval.
func (s *Service) Report(ctx context.Context, stewardID string, report stewardremoval.Report) (*business.StewardRemoval, error) {
	if err := report.Validate(); err != nil {
		return nil, err
	}
	device := Device(stewardID)
	record, _, err := s.change(ctx, stewardID, &device, func(record *business.StewardRecord) (*business.StewardRemoval, error) {
		r := record.Removal
		if r == nil || r.ID != report.ExecutionID || r.State == business.StewardRemovalCancelled {
			return nil, ErrUnknownRemoval
		}
		return s.reported(r, report), nil
	})
	if unknownSteward(err) {
		return nil, ErrUnknownRemoval
	}
	if err != nil {
		return nil, err
	}
	return record.Removal, nil
}

// reported is r after report, or nil when the report changes nothing: a finished
// removal stays as it is, and so does one that already holds the report.
func (s *Service) reported(r *business.StewardRemoval, report stewardremoval.Report) *business.StewardRemoval {
	state := business.StewardRemovalFailed
	if report.Outcome == stewardremoval.OutcomeFinished {
		state = business.StewardRemovalFinished
	}
	same := r.State == state && r.Reason == report.Reason && slices.Equal(r.Left, report.Left)
	if r.State == business.StewardRemovalFinished || same {
		return nil
	}
	next := r.Clone()
	now := s.now()
	next.State, next.Reason, next.EndedAt = state, report.Reason, &now
	next.Left = slices.Clone(report.Left)
	return next
}

// Withdraw ends an open removal because of something other than the device's
// report (business.StewardRemoval.Interrupted). It leaves an ended one.
func (s *Service) Withdraw(ctx context.Context, stewardID, cause string, actor Actor) error {
	_, _, err := s.change(ctx, stewardID, &actor, func(record *business.StewardRecord) (*business.StewardRemoval, error) {
		if r := record.Removal; r.Open() {
			return r.Interrupted(cause, s.now()), nil
		}
		return nil, nil
	})
	if unknownSteward(err) {
		return nil
	}
	return err
}
