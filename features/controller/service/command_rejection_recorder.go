// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// fenceRetryWriteTimeout bounds the store write after a fence retry send.
const fenceRetryWriteTimeout = 10 * time.Second

// Rejection reason codes a steward may report (Issue #4569). The set is closed:
// the reason arrives from a possibly compromised steward, so anything outside it
// is ignored, and DeliveryDetail is always written from these constants rather
// than from the wire string.
const (
	RejectionTermFenced      = controlplaneTypes.RejectionTermFenced
	RejectionUnauthenticated = controlplaneTypes.RejectionUnauthenticated
	RejectionWrongSteward    = controlplaneTypes.RejectionWrongSteward
	RejectionStaleTimestamp  = controlplaneTypes.RejectionStaleTimestamp
	RejectionDuplicateID     = controlplaneTypes.RejectionDuplicateID
	RejectionParamsTooLarge  = controlplaneTypes.RejectionParamsTooLarge
	RejectionInvalidCommand  = controlplaneTypes.RejectionInvalidCommand
)

// knownRejectionReasons maps each accepted wire reason to the controller's own
// constant for it.
var knownRejectionReasons = map[string]string{
	RejectionTermFenced:      RejectionTermFenced,
	RejectionUnauthenticated: RejectionUnauthenticated,
	RejectionWrongSteward:    RejectionWrongSteward,
	RejectionStaleTimestamp:  RejectionStaleTimestamp,
	RejectionDuplicateID:     RejectionDuplicateID,
	RejectionParamsTooLarge:  RejectionParamsTooLarge,
	RejectionInvalidCommand:  RejectionInvalidCommand,
}

// FenceRetrier re-sends a command a steward rejected on its term fence
// (Issue #4866). *commands.Publisher satisfies it. RetryFenced only schedules
// the re-send, under commandID, and returns false once the retry budget of delivery
// row rowID is spent.
type FenceRetrier interface {
	RetryFenced(rowID, commandID, stewardID string, cmdType controlplaneTypes.CommandType, params map[string]interface{}, onSent func(attempt int, err error)) bool
}

// UnrecordedRejectionHandler ends the work behind a command that a steward
// refused and that has no delivery record (the job dispatcher's execute_script
// is one). stewardID is the authenticated identity of the refusing steward and
// reason is a code of the closed rejection set. It reports whether it claimed
// the refusal. *dispatcher.Dispatcher satisfies it.
type UnrecordedRejectionHandler interface {
	HandleUnrecordedRejection(ctx context.Context, stewardID, commandID, reason string) bool
}

// CommandRejectionRecorder records a steward's receive-path rejection of a
// command on the command's delivery record (Issue #4569): DeliveryStatus
// rejected and DeliveryDetail set to the reason code, except that a
// duplicate_id report means the steward already holds the command, so the
// record moves to delivered instead. For a sync_config that report changes
// nothing: the steward holds the command but may not have applied it, so the
// record keeps waiting for the steward's own report (ConfirmConfigSync).
//
// A response names the command ID the steward received, which for a repeated
// sync_config is not the record's ID (DeliveryRow).
//
// Responses reach only the controller node holding the steward's stream; the
// command store is shared, so that node can update the record directly.
type CommandRejectionRecorder struct {
	store  business.CommandStore
	logger logging.Logger

	mu        sync.Mutex
	counts    map[string]int64
	retrier   FenceRetrier
	floorSent *FloorSentTracker
	conns     ConnectionStateSource
	unrecord  UnrecordedRejectionHandler
}

// ConnectionStateSource reports the connection a node holds for a steward and
// whether it has declared its capabilities. *commands.CapabilityResolver
// satisfies it.
type ConnectionStateSource interface {
	Connection(stewardID string) (connectionID string, declared bool)
}

// SetFloorSentTracker supplies the rows the drain hook sent in the floor form and
// the source of the steward's connection state. An unauthenticated refusal of
// such a row, from a connection that has since declared, is the current steward
// refusing the stamped v1 form: the command did not run and must be re-issued.
// The recorder writes that outcome itself
// (business.DeliveryDetailSigningFormRefusedReissue), the same one the
// late-declaration replay writes, so the row reads the same whichever of the two
// gets there first. A refusal from a connection that has not declared is a real
// floor steward's and is recorded as the generic reason like any other.
func (r *CommandRejectionRecorder) SetFloorSentTracker(t *FloorSentTracker, conns ConnectionStateSource) {
	r.mu.Lock()
	r.floorSent = t
	r.conns = conns
	r.mu.Unlock()
}

// signingFormRefusal reports whether the unauthenticated refusal of row id is the
// refusal of a floor-form command by a connection that has declared.
func (r *CommandRejectionRecorder) signingFormRefusal(stewardID, id string) bool {
	r.mu.Lock()
	tracker, conns := r.floorSent, r.conns
	r.mu.Unlock()
	if tracker == nil || conns == nil {
		return false
	}
	sentOn, tracked := tracker.ConnectionOf(stewardID, id)
	if !tracked {
		return false
	}
	live, declared := conns.Connection(stewardID)
	return declared && live == sentOn
}

// SetUnrecordedRejectionHandler sets the handler for a refusal of a command
// with no delivery record. It is set after construction because the job
// dispatcher is wired after the recorder. A duplicate_id refusal (the steward
// already holds the command) and a term_fenced refusal are never passed to it.
func (r *CommandRejectionRecorder) SetUnrecordedRejectionHandler(h UnrecordedRejectionHandler) {
	r.mu.Lock()
	r.unrecord = h
	r.mu.Unlock()
}

// SetRetrier enables bounded retry of retryable term_fenced rejections. It is
// set after construction because the publisher is built after the recorder.
func (r *CommandRejectionRecorder) SetRetrier(retrier FenceRetrier) {
	r.mu.Lock()
	r.retrier = retrier
	r.mu.Unlock()
}

func (r *CommandRejectionRecorder) getRetrier() FenceRetrier {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.retrier
}

// NewCommandRejectionRecorder constructs the recorder over a command store.
func NewCommandRejectionRecorder(store business.CommandStore, logger logging.Logger) *CommandRejectionRecorder {
	return &CommandRejectionRecorder{
		store:  store,
		logger: logger,
		counts: make(map[string]int64),
	}
}

// Subscribe registers the recorder on a server-mode control plane provider.
func (r *CommandRejectionRecorder) Subscribe(ctx context.Context, sub controlplaneInterfaces.ResponseSubscriber) error {
	if err := sub.SubscribeResponses(ctx, r.HandleResponse); err != nil {
		return fmt.Errorf("subscribe to steward responses: %w", err)
	}
	return nil
}

// RejectionCounts returns a snapshot of the per-reason counter. Unknown reasons
// and responses dropped by the ownership check are never counted.
func (r *CommandRejectionRecorder) RejectionCounts() map[string]int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]int64, len(r.counts))
	for k, v := range r.counts {
		out[k] = v
	}
	return out
}

// HandleResponse is the controlplane ResponseHandler. It never returns an error
// for a response it declines to act on.
func (r *CommandRejectionRecorder) HandleResponse(ctx context.Context, resp *controlplaneTypes.Response) error {
	if resp == nil || resp.Success || resp.CommandID == "" {
		return nil
	}

	wireReason := rejectionReasonOf(resp)
	reason, ok := knownRejectionReasons[wireReason]
	if !ok {
		r.logger.Warn("Ignoring command rejection with unknown reason",
			"command_id", logging.SanitizeLogValue(resp.CommandID),
			"steward_id", logging.SanitizeLogValue(resp.StewardID),
			"reason", logging.SanitizeLogValue(wireReason))
		return nil
	}

	rec, err := DeliveryRow(ctx, r.store, resp.CommandID)
	if err != nil {
		return r.handleLoadFailure(ctx, resp, reason, err)
	}

	// A steward may only mark its own records.
	if rec.StewardID != resp.StewardID {
		r.logger.Warn("Dropping command rejection from a steward that does not own the record",
			"command_id", logging.SanitizeLogValue(resp.CommandID),
			"response_steward_id", logging.SanitizeLogValue(resp.StewardID),
			"record_steward_id", logging.SanitizeLogValue(rec.StewardID))
		return nil
	}

	r.count(reason)

	if !awaitsAnswer(rec) || (reason == RejectionDuplicateID && isConfigSync(rec)) {
		r.logger.Debug("Command rejection left record unchanged",
			"command_id", logging.SanitizeLogValue(resp.CommandID),
			"delivery_status", string(rec.DeliveryStatus),
			"reason", reason)
		return nil
	}

	if r.retryFenced(rec, resp, reason) {
		return nil
	}
	return r.recordRejection(ctx, rec, resp, reason)
}

// recordRejection writes the outcome of a rejection to the row it answers. A row that
// became final, or was deleted, in the meantime is left as it is.
func (r *CommandRejectionRecorder) recordRejection(ctx context.Context, rec *business.CommandRecord, resp *controlplaneTypes.Response, reason string) error {
	status := business.DeliveryStatusRejected
	if reason == RejectionDuplicateID {
		// The steward already holds this ID, so the command was delivered.
		status = business.DeliveryStatusDelivered
	}
	detail := r.detailFor(reason, rec)
	if err := r.store.UpdateDeliveryStatus(ctx, rec.ID, status, detail); err != nil {
		if errors.Is(err, business.ErrDeliveryStatusTerminal) || errors.Is(err, business.ErrCommandNotFound) {
			r.logger.Debug("Command rejection not recorded",
				"command_id", logging.SanitizeLogValue(resp.CommandID),
				"error", logging.SanitizeLogValue(err.Error()))
			return nil
		}
		return fmt.Errorf("record command rejection: %w", err)
	}

	r.logger.Warn("Steward rejected command",
		"command_id", logging.SanitizeLogValue(resp.CommandID),
		"steward_id", logging.SanitizeLogValue(resp.StewardID),
		"reason", reason,
		"delivery_detail", detail,
		"delivery_status", string(status))
	return nil
}

// handleLoadFailure handles a rejection whose delivery record could not be
// loaded. A command with no delivery record is counted and offered to the
// unrecorded-rejection handler; any other store error is returned.
func (r *CommandRejectionRecorder) handleLoadFailure(ctx context.Context, resp *controlplaneTypes.Response, reason string, err error) error {
	if !errors.Is(err, business.ErrCommandNotFound) {
		return fmt.Errorf("load command record: %w", err)
	}
	r.count(reason)
	if r.offerUnrecorded(ctx, resp, reason) {
		return nil
	}
	r.logger.Warn("Command rejection for a command with no delivery record",
		"command_id", logging.SanitizeLogValue(resp.CommandID),
		"steward_id", logging.SanitizeLogValue(resp.StewardID),
		"reason", logging.SanitizeLogValue(reason))
	return nil
}

// offerUnrecorded passes a refusal of a command with no delivery record to the
// unrecorded-rejection handler and reports whether the handler claimed it. A
// duplicate_id refusal means the steward already holds the command and a
// term_fenced refusal keeps its own handling, so neither is offered.
func (r *CommandRejectionRecorder) offerUnrecorded(ctx context.Context, resp *controlplaneTypes.Response, reason string) bool {
	r.mu.Lock()
	h := r.unrecord
	r.mu.Unlock()
	if h == nil || reason == RejectionDuplicateID || reason == RejectionTermFenced {
		return false
	}
	return h.HandleUnrecordedRejection(ctx, resp.StewardID, resp.CommandID, reason)
}

// retryFenced re-sends a term_fenced rejection the steward marked retryable with a
// freshly read term, and reports whether it did. Both the reason and the flag are
// required: the flag comes from a steward that may be compromised. So does the command
// ID, whose repeat suffix it can vary: the retries are counted per row.
func (r *CommandRejectionRecorder) retryFenced(rec *business.CommandRecord, resp *controlplaneTypes.Response, reason string) bool {
	retrier := r.getRetrier()
	if retrier == nil || reason != RejectionTermFenced || !retryableOf(resp) {
		return false
	}
	if retrier.RetryFenced(rec.ID, resp.CommandID, rec.StewardID, controlplaneTypes.CommandType(rec.Type), rec.Payload, r.fenceRetrySent(rec)) {
		r.logger.Info("Retrying fence-rejected command with a fresh term",
			"command_id", logging.SanitizeLogValue(resp.CommandID),
			"steward_id", logging.SanitizeLogValue(resp.StewardID))
		return true
	}
	r.logger.Warn("Fence retries exhausted; recording command as rejected",
		"command_id", logging.SanitizeLogValue(resp.CommandID),
		"steward_id", logging.SanitizeLogValue(resp.StewardID))
	return false
}

// detailFor is the DeliveryDetail recorded for a rejection: the reason code, or
// the re-issue detail for a floor-form row a declared connection refused.
func (r *CommandRejectionRecorder) detailFor(reason string, rec *business.CommandRecord) string {
	if reason == RejectionUnauthenticated && r.signingFormRefusal(rec.StewardID, rec.ID) {
		return business.DeliveryDetailSigningFormRefusedReissue
	}
	return reason
}

// fenceRetrySent returns the onSent callback for one record's fence retries. It
// runs on the publisher's timer goroutine, so it uses its own context.
func (r *CommandRejectionRecorder) fenceRetrySent(rec *business.CommandRecord) func(attempt int, err error) {
	return func(attempt int, sendErr error) {
		ctx, cancel := context.WithTimeout(context.Background(), fenceRetryWriteTimeout)
		defer cancel()

		if err := r.recordFenceRetry(ctx, rec, attempt, sendErr); err != nil {
			if errors.Is(err, business.ErrDeliveryStatusTerminal) {
				r.logger.Debug("Fence retry outcome not recorded",
					"command_id", logging.SanitizeLogValue(rec.ID),
					"error", logging.SanitizeLogValue(err.Error()))
				return
			}
			r.logger.Warn("Failed to record fence retry outcome",
				"command_id", logging.SanitizeLogValue(rec.ID),
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
}

// recordFenceRetry writes the outcome of one fence retry send onto rec's row.
func (r *CommandRejectionRecorder) recordFenceRetry(ctx context.Context, rec *business.CommandRecord, attempt int, sendErr error) error {
	if isConfigSync(rec) {
		if sendErr != nil {
			// The retrier logged the error.
			return MarkNotSent(ctx, r.store, rec, sendErr)
		}
		_, err := MarkSent(ctx, r.store, rec)
		return err
	}
	if sendErr != nil {
		// Back to pending so the on-connect drain picks it up.
		return r.store.UpdateDeliveryStatus(ctx, rec.ID, business.DeliveryStatusPending, logging.SanitizeLogValue(sendErr.Error()))
	}
	return r.store.UpdateDeliveryStatus(ctx, rec.ID, business.DeliveryStatusDelivered,
		fmt.Sprintf("%s: delivered on retry %d", RejectionTermFenced, attempt))
}

func (r *CommandRejectionRecorder) count(reason string) {
	r.mu.Lock()
	r.counts[reason]++
	r.mu.Unlock()
}

// retryableOf reports whether the steward marked the rejection retryable.
func retryableOf(resp *controlplaneTypes.Response) bool {
	b, ok := resp.Details["retryable"].(bool)
	return ok && b
}

// rejectionReasonOf reads the reason code from Details["reason"], falling back
// to Message, which carries the same code by contract.
func rejectionReasonOf(resp *controlplaneTypes.Response) string {
	return resp.RejectionReason()
}
