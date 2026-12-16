// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// A run's access ends on any revocation of its origin, also for a run that already
// started (Epic #6900). The engine asks before every step whether the origin the run
// record names is still live in the run tenant; a run whose origin is no longer live
// does not start another step. A step already running is not interrupted by the check
// (a script already sent to a steward keeps running there). A run whose record names
// no origin (no record, as for the registration hook; a credential with no account; a
// record stored before origins were recorded) is not checked; its script steps queue
// commands with no origin, which the relay serves nothing.

// RunOriginCheck decides whether origin is still live for a run in tenantID: "" when
// it is, else the reason it is not (a closed code that names no tenant). An error
// means it could not be decided. It is called before every step, possibly from
// concurrent branches, and reads the durable stores on each call.
type RunOriginCheck func(ctx context.Context, origin business.RunOrigin, tenantID string) (string, error)

// Reasons the engine records itself when it stops a run at the origin check.
const (
	// RunOriginReasonUnknown: the origin the run record names is incomplete or of
	// a kind this release does not know. It is never live.
	RunOriginReasonUnknown = "origin_unknown"
	// RunOriginReasonUnavailable: the check could not be made. It fails closed.
	RunOriginReasonUnavailable = "authorization_unavailable"
)

// ErrRunOriginRevoked is the reason recorded when a run is stopped because its origin
// is no longer live. Readers of the execution see only it; the specific reason code
// is logged.
var ErrRunOriginRevoked = errors.New("run stopped: the run's origin was revoked")

// RunOrigin returns the origin the record names and whether it names one. A nil
// record names none.
func (r *RunRecord) RunOrigin() (business.RunOrigin, bool) {
	if r == nil || r.Origin == nil {
		return business.RunOrigin{}, false
	}
	return *r.Origin, true
}

// storedOrigin is the origin rec names, for the execution payload and the approval
// checkpoint, which store it beside the record.
func storedOrigin(rec *RunRecord) *business.RunOrigin {
	if rec == nil {
		return nil
	}
	return rec.Origin
}

// withStoredOrigin is a copy of rec naming origin, the origin stored beside it; rec
// itself when either is nil.
func withStoredOrigin(rec *RunRecord, origin *business.RunOrigin) *RunRecord {
	if rec == nil || origin == nil {
		return rec
	}
	c := *rec
	c.Origin = origin
	return &c
}

// SetRunOriginCheck binds the origin check the engine makes before every step of a
// run that has a run record. Nil turns the check off. Runs started before the call
// keep the check they started with.
func (e *Engine) SetRunOriginCheck(check RunOriginCheck) {
	e.mutex.Lock()
	e.originCheck = check
	e.mutex.Unlock()
}

func (e *Engine) runOriginCheck() RunOriginCheck {
	e.mutex.RLock()
	defer e.mutex.RUnlock()
	return e.originCheck
}

// originGate is the origin check of one run. It travels in the run's context, so
// every step, including those of parallel branches and fan-out workers, reaches it.
type originGate struct {
	check  RunOriginCheck
	origin business.RunOrigin
	tenant string
	cancel context.CancelFunc

	mu      sync.Mutex
	stopErr error
}

type originGateKey struct{}

// withOriginGate returns ctx carrying the origin gate of a run in tenantID whose
// record names an origin, when the engine has a check; else ctx unchanged. grantGuarded
// is true for a restricted run whose run guard decides its grant before every step:
// when the grant is the run's origin that guard is the origin check (the grant revoked
// or expired, or the run ended, stops the run), and no second check is added.
func (e *Engine) withOriginGate(ctx context.Context, cancel context.CancelFunc, record *RunRecord, tenantID string, grantGuarded bool) context.Context {
	check := e.runOriginCheck()
	origin, named := record.RunOrigin()
	if check == nil || !named || grantGuarded && origin.Kind == business.RunOriginGrant {
		return ctx
	}
	return context.WithValue(ctx, originGateKey{}, &originGate{check: check, origin: origin, tenant: tenantID, cancel: cancel})
}

func originGateFrom(ctx context.Context) *originGate {
	if ctx == nil {
		return nil
	}
	g, _ := ctx.Value(originGateKey{}).(*originGate)
	return g
}

// admitOrigin runs before every step: a run already stopped refuses the step; else the
// origin is checked now, and a revoked, unknown or uncheckable origin stops the run.
// The stop is latched: no later step of the run checks again.
func (e *Engine) admitOrigin(ctx context.Context, execution *WorkflowExecution, step Step) error {
	g := originGateFrom(ctx)
	if g == nil {
		return nil
	}
	if err := g.stopped(); err != nil {
		return err
	}
	reason := RunOriginReasonUnknown
	if g.origin.Known() {
		var err error
		if reason, err = g.check(ctx, g.origin, g.tenant); err != nil {
			reason = RunOriginReasonUnavailable
		}
	}
	if reason == "" {
		return nil
	}
	e.logger.Warn("Workflow run stopped before a step: its origin is no longer live",
		"event", "workflow_origin_revoked",
		"execution_id", logging.SanitizeLogValue(execution.ID),
		"step", logging.SanitizeLogValue(step.Name),
		"reason", logging.SanitizeLogValue(reason))
	err := g.stop(ErrRunOriginRevoked)
	return NewWorkflowError(ErrorCodeCancellation, err.Error(), step.Name, step.Type, err)
}

// stop records why the run stops and cancels it. The first reason wins.
func (g *originGate) stop(reason error) error {
	g.mu.Lock()
	first := g.stopErr == nil
	if first {
		g.stopErr = reason
	}
	recorded := g.stopErr
	g.mu.Unlock()
	if first && g.cancel != nil {
		g.cancel()
	}
	return recorded
}

func (g *originGate) stopped() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stopErr
}

// finishOriginStop ends a run its origin check stopped, cancelled with the recorded
// reason, even when a try block or an error policy swallowed the step error. It
// reports whether it did.
func (e *Engine) finishOriginStop(execution *WorkflowExecution) bool {
	g := originGateFrom(execution.Context)
	if g == nil {
		return false
	}
	reason := g.stopped()
	if reason == nil {
		return false
	}
	details := NewWorkflowError(ErrorCodeCancellation, reason.Error(), execution.GetCurrentStep(), "", reason).
		WithVariableState(execution.Variables)
	execution.Finish(StatusCancelled, time.Now(), details.Error(), details)
	e.logger.Warn("Workflow execution stopped: its origin is no longer live",
		"execution_id", logging.SanitizeLogValue(execution.ID))
	return true
}
