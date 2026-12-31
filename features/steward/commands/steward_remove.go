// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package commands

import (
	"context"
	"errors"
	"slices"
	"time"

	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
)

// verbStewardRemove removes the agent from this device (Remover).
const verbStewardRemove = "steward.remove"

// actionTargetKindSteward is the target kind of verbStewardRemove. The target name
// is the steward's own ID.
const actionTargetKindSteward = "steward"

const (
	// removalMargin is what the context of a removal has beyond the start's own
	// bound: the Remover cleans up after a start that used all of it.
	removalMargin = 2 * time.Minute
	// removalSendTimeout bounds the send of a removal's result.
	removalSendTimeout = 30 * time.Second
)

// removalReasonBytes bounds Details["reason"] of a removal that did not start.
const removalReasonBytes = stewardremoval.MaxReasonBytes

// Remover removes the agent from this device in a job of its own.
type Remover interface {
	// Start checks that the removal can run and starts its job, or uses the one that
	// already runs. The caller calls release after it reported the start: the job then
	// goes on without waiting any longer. Or it calls discard, before release, to take
	// the removal back, which does nothing to a job that another request joined and
	// returns stewardremoval.ErrStillRunning then.
	Start(ctx context.Context, executionID string) (release func(), discard func() error, err error)
}

// RemovalHost is what the steward tells the handler about a removal. A nil
// function says nothing.
type RemovalHost struct {
	// Locked reports whether the steward is locked or report-only now.
	Locked func() bool
	// Lifetime returns a context that ends when the client that runs the
	// command shuts down, or when base does.
	Lifetime func(base context.Context) (context.Context, context.CancelFunc)
}

// SetRemovalHost gives the handler what the steward tells a removal.
func (h *Handler) SetRemovalHost(host RemovalHost) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.removalHost = host
}

func (h *Handler) host() RemovalHost {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.removalHost
}

// isRemoval reports whether cmd asks for steward.remove, authorized or not.
func isRemoval(cmd *cpTypes.Command) bool {
	return cmd.Type == cpTypes.CommandStewardAction && cmd.Params["verb"] == verbStewardRemove
}

// removalContext is the context of a removal: its start copies the program and
// starts a job, which takes longer than other commands may.
func (h *Handler) removalContext() (context.Context, context.CancelFunc) {
	base, release := context.Background(), context.CancelFunc(func() {})
	if lifetime := h.host().Lifetime; lifetime != nil {
		base, release = lifetime(base)
	}
	ctx, cancel := context.WithTimeout(base, stewardremoval.StartTimeout+removalMargin)
	return ctx, func() {
		cancel()
		release()
	}
}

// ErrRemovalUnsupported means this device cannot remove the agent this way.
var ErrRemovalUnsupported = stewardremoval.ErrUnsupported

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

// errRemovalLocked is why a removal without a person's signature does not go on.
var errRemovalLocked = errors.New("the device is locked: this request removes nothing; " +
	"a locked device is removed only with a person's signature")

// errRemovalLockedJoined is errRemovalLocked for a request that joined a removal
// which goes on.
var errRemovalLockedJoined = errors.New("the device is locked: an earlier removal is still running, " +
	"and this request does not stop it; a locked device is removed only with a person's signature")

// lockedRefusal is why an unsigned removal was not let go on, by what discarding
// its job returned.
func lockedRefusal(discarded error) error {
	if errors.Is(discarded, stewardremoval.ErrStillRunning) {
		return errRemovalLockedJoined
	}
	return errors.Join(errRemovalLocked, discarded)
}

// lockedNow reports whether the steward is locked or report-only at this moment.
func (h *Handler) lockedNow() bool {
	locked := h.host().Locked
	return locked != nil && locked()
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

	h.removalMu.Lock()
	defer h.removalMu.Unlock()
	// handleStewardAction verified the envelope when one is there.
	unsigned := !hasAnyOperatorProofParam(cmd)
	if unsigned && h.lockedNow() {
		h.reportRemovalNotStarted(cmd, executionID, errRemovalLocked)
		return nil
	}
	release, discard, err := h.startRemoval(ctx, executionID)
	if err != nil {
		h.reportRemovalNotStarted(cmd, executionID, err)
		return nil
	}
	// Deferred so the job is released or discarded whatever becomes of the report.
	// The steward can have become locked while the job started.
	defer h.finishRemoval(cmd, executionID, unsigned, release, discard)
	if unsigned && h.lockedNow() {
		return nil
	}
	h.logger.Info("steward_action: removal started",
		"command_id", logging.SanitizeLogValue(cmd.ID))
	h.sendRemovalEvent(h.removalEvent(cmd, executionID, ActionResultOK))
	return nil
}

// finishRemoval releases the started job, or discards it when the steward is
// locked by now and no person signed the removal.
func (h *Handler) finishRemoval(cmd *cpTypes.Command, executionID string, unsigned bool,
	release func(), discard func() error) {
	if !unsigned || !h.lockedNow() {
		release()
		return
	}
	h.reportRemovalNotStarted(cmd, executionID, lockedRefusal(discard()))
}

// startRemoval calls the Remover. The caller holds removalMu.
func (h *Handler) startRemoval(ctx context.Context, executionID string) (func(), func() error, error) {
	h.mu.RLock()
	remover := h.remover
	h.mu.RUnlock()
	if remover == nil {
		return nil, nil, ErrRemovalUnsupported
	}
	return remover.Start(ctx, executionID)
}

// reportRemovalNotStarted sends the completion event of a removal whose job did
// not start, with the reason.
func (h *Handler) reportRemovalNotStarted(cmd *cpTypes.Command, executionID string, err error) {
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
	h.sendRemovalEvent(event)
}

// sendRemovalEvent sends the result of a removal. It has its own context: the
// one of the command may be over, by the time the start took or by a shutdown.
func (h *Handler) sendRemovalEvent(event *cpTypes.Event) {
	ctx, cancel := context.WithTimeout(context.Background(), removalSendTimeout)
	defer cancel()
	h.sendStatus(ctx, event)
}

// removalEvent is the completion event of steward.remove: that of any action,
// with the verb.
func (h *Handler) removalEvent(cmd *cpTypes.Command, executionID, resultCode string) *cpTypes.Event {
	event := h.actionResultEvent(cmd, executionID, resultCode)
	event.Details["verb"] = verbStewardRemove
	return event
}
