// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package commands

import (
	"context"
	"errors"
	"slices"

	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
)

// verbStewardRemove removes the agent from this device (Remover).
const verbStewardRemove = "steward.remove"

// actionTargetKindSteward is the target kind of verbStewardRemove. The target name
// is the steward's own ID.
const actionTargetKindSteward = "steward"

// removalReasonBytes bounds Details["reason"] of a removal that did not start.
const removalReasonBytes = stewardremoval.MaxReasonBytes

// Remover removes the agent from this device in a job of its own.
type Remover interface {
	// Start checks that the removal can run and starts its job, or continues to use the one that runs. release lets the job go on; the caller calls it after it reported the start.
	Start(ctx context.Context, executionID string) (release func(), err error)
}

// ErrRemovalUnsupported means this device cannot remove the agent this way.
var ErrRemovalUnsupported = errors.New("remote removal is not supported")

// SetRemover gives the handler the means to run steward.remove. Without one the
// verb is answered with the result code "unsupported".
func (h *Handler) SetRemover(r Remover) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.remover = r
}

// removalNeedsNoProof reports whether cmd, whose verb is verb, may run without an
// operator envelope. That is so only for steward.remove with no operator-proof
// param at all, on a handler that is not locked and that verifies the controller's
// command signature. A handler without a verifier accepts unsigned commands, so
// there the envelope is still required.
func (h *Handler) removalNeedsNoProof(cmd *cpTypes.Command, verb string) bool {
	return verb == verbStewardRemove && h.locked == nil && h.HasVerifier() && !hasAnyOperatorProofParam(cmd)
}

// hasAnyOperatorProofParam reports whether cmd carries any param of an operator
// envelope, whatever its value.
func hasAnyOperatorProofParam(cmd *cpTypes.Command) bool {
	present := func(key string) bool {
		_, ok := cmd.Params[key]
		return ok
	}
	return present("targets") || slices.ContainsFunc(operatorProofParamKeys[:], present)
}

// restoreRemovalExecutionID gives a removal the execution_id string the controller
// sent: the transport decodes one made of digits only as a number.
func restoreRemovalExecutionID(signed *cpTypes.SignedCommand) {
	if signed.Command.Type == cpTypes.CommandStewardAction && wireParam(signed, "verb") == verbStewardRemove {
		restoreRawStringParams(signed, []string{"execution_id"})
	}
}

// handleRemoval starts the removal of this steward. handleStewardAction has
// authorized cmd and checked its param keys, verb and target kind.
func (h *Handler) handleRemoval(ctx context.Context, cmd *cpTypes.Command, name string, parameters map[string]string, executionID string) error {
	switch {
	case name != h.stewardID:
		return rejectAction(h, cmd, "invalid target name", errors.New("target is not this steward"))
	case len(parameters) != 0:
		return rejectAction(h, cmd, "unexpected param", errors.New("verb takes no parameters"))
	case !stewardremoval.ValidExecutionID(executionID):
		return rejectAction(h, cmd, "invalid execution id", errors.New("execution_id does not match the allowed pattern"))
	}

	release, err := h.startRemoval(ctx, executionID)
	if err != nil {
		h.reportRemovalNotStarted(ctx, cmd, executionID, err)
		return nil
	}
	// Deferred so the job goes on whatever becomes of the report.
	defer release()
	h.logger.Info("steward_action: removal started",
		"command_id", logging.SanitizeLogValue(cmd.ID))
	h.sendStatus(ctx, h.removalEvent(cmd, executionID, ActionResultOK))
	return nil
}

// startRemoval calls the Remover, one caller at a time.
func (h *Handler) startRemoval(ctx context.Context, executionID string) (func(), error) {
	h.mu.RLock()
	remover := h.remover
	h.mu.RUnlock()
	if remover == nil {
		return nil, ErrRemovalUnsupported
	}
	h.removalMu.Lock()
	defer h.removalMu.Unlock()
	return remover.Start(ctx, executionID)
}

// reportRemovalNotStarted sends the completion event of a removal whose job did
// not start, with the reason.
func (h *Handler) reportRemovalNotStarted(ctx context.Context, cmd *cpTypes.Command, executionID string, err error) {
	code := ActionResultFailed
	if errors.Is(err, ErrRemovalUnsupported) {
		code = ActionResultUnsupported
	}
	h.logger.Warn("steward_action: removal did not start",
		"command_id", logging.SanitizeLogValue(cmd.ID),
		"result_code", code,
		"error", logging.SanitizeLogValue(err.Error()))
	event := h.removalEvent(cmd, executionID, code)
	event.Details["reason"] = stewardremoval.CleanText(err.Error(), removalReasonBytes)
	h.sendStatus(ctx, event)
}

// removalEvent is the completion event of steward.remove: that of any action,
// with the verb.
func (h *Handler) removalEvent(cmd *cpTypes.Command, executionID, resultCode string) *cpTypes.Event {
	event := h.actionResultEvent(cmd, executionID, resultCode)
	event.Details["verb"] = verbStewardRemove
	return event
}
