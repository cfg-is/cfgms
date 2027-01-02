// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Fire time (ADR-036 Amendment 3, point 3, Epic #6490). Every trigger fire — the cron
// scheduler, in-process event processing and the manual run-now route — reaches the
// controller's WorkflowTrigger, which runs Firer.Fire. Fire asks the one
// FireAuthorizer whether the trigger may start a run now and, only when it may, starts
// the pinned, published version in each target tenant, attributed to the trigger's
// owner. A run's permissions come from the content version's declared list. The
// outcome is stored on the trigger (FireRecorder) and audited (FireAuditor). The
// trigger package knows no accounts, tenants or publications: the check lives behind
// FireAuthorizer, in the controller.

// Reason codes of a refused or partly refused fire.
const (
	FireReasonTriggerNotActive         = "trigger_not_active"
	FireReasonOwnerUnknown             = "owner_unknown"
	FireReasonNoPinnedVersion          = "no_pinned_version"
	FireReasonOwnerDeleted             = "owner_deleted"
	FireReasonOwnerDisabled            = "owner_disabled"
	FireReasonOwnerLostAccess          = "owner_lost_access"
	FireReasonVersionNotFound          = "version_not_found"
	FireReasonVersionNotVerified       = "version_not_verified"
	FireReasonAuthorizationUnavailable = "authorization_unavailable"
	// FireReasonTenantUnavailable drops a tenant that no longer exists, is not active
	// or is no longer in the trigger tenant's subtree.
	FireReasonTenantUnavailable = "tenant_unavailable"
	// FireReasonOverLimit drops a clients candidate past workflow.MaxRunFanoutTargets.
	FireReasonOverLimit = "over_limit"
	// FireReasonNoTarget refuses a fire whose every tenant was dropped, not all of them
	// for owner_lost_access.
	FireReasonNoTarget = "no_target"
	// FireReasonRecordUnavailable refuses a fan-out fire whose fan-out record could not
	// be created or first stored: nothing starts without it.
	FireReasonRecordUnavailable = "record_unavailable"
	// Grant authority (a trigger bound to an automation grant).
	FireReasonGrantRevoked            = "grant_revoked"
	FireReasonGrantExpired            = "grant_expired"
	FireReasonGrantUnavailable        = "grant_unavailable"
	FireReasonOutsideGrantReach       = "outside_grant_reach"
	FireReasonVersionNotApproved      = "version_not_approved"
	FireReasonEventTenantOutsideScope = "event_tenant_outside_scope"
	FireReasonGrantRunRefused         = "grant_run_refused"
	// FireReasonCallsOtherWorkflows refuses a start of a version that calls other
	// workflows (a workflow, error_workflow or composite step, at any depth) where only
	// the one version started may run: a trigger's fire or run now, a start under an
	// automation grant and a run of a shared version. It refuses that start only; it
	// never stops the trigger.
	FireReasonCallsOtherWorkflows = "calls_other_workflows"
	// FireReasonRunNowNotPermitted refuses a run now whose caller is not the trigger's
	// owner and may not trigger the run (workflow:execute) in a tenant it runs in. It is
	// the caller's refusal, not the trigger's: it is audited but not stored as the
	// trigger's last fire, and the caller is answered 403.
	FireReasonRunNowNotPermitted = "run_now_not_permitted"
	// FireReasonTenantOutsideScope is the reason a run's relay access ends when the
	// trigger's scope, resolved now, no longer names the run's tenant (an administrator
	// narrowed it after the fire). It is a run-time reason only: a fire runs in the
	// tenants its scope names, so it never meets it.
	FireReasonTenantOutsideScope = "tenant_outside_scope"
)

// Outcomes of a FireRecord.
const (
	// FireOutcomeStarted: at least one run started.
	FireOutcomeStarted = "started"
	// FireOutcomeRefused: the fire-time check refused the fire; nothing started.
	FireOutcomeRefused = "refused"
	// FireOutcomeFailed: the check allowed the fire but no run could be started.
	FireOutcomeFailed = "failed"
)

// FireReasonStartFailed is the reason of a failed start that has no more specific one
// (start_failure.go), and of a FireOutcomeFailed record whose targets failed for
// different reasons.
const FireReasonStartFailed = "start_failed"

// FireAuthorizer is the one fire-time authorization point (ADR-036 Amendment 3, point 3).
type FireAuthorizer interface {
	// AuthorizeTriggerFire returns the plan of runs trig may start now, or a refusal.
	// On a refusal the plan may be non-nil, carrying only the tenants it dropped.
	AuthorizeTriggerFire(ctx context.Context, trig *Trigger) (*FirePlan, *FireRefusal)
}

// FirePlan is what an allowed fire starts.
type FirePlan struct {
	Version     *workflow.VersionedWorkflow // the pinned, verified version
	OwnerTenant string                      // tenant that holds the version: the trigger's tenant, or for a script-run workflow the library that holds its script
	Targets     []string                    // tenants to run in
	Dropped     []FireDroppedTenant         // tenants left out of this run, with the reason
	// Starter starts the run of one target when the authority needs its own start (a
	// grant: a restricted run bound to the grant). Nil means the default engine start
	// on the owner's authority.
	Starter RunStarter
	// RunNowBy is the person (or API key) who ran the trigger now when that is not
	// its owner; each run's origin names it, so it must stay live too. Nil otherwise.
	RunNowBy *business.RunOrigin
	// CheckedAt is when the fire-time check began: the start of each run of the fire,
	// so a revocation after the check ends a run started after it (Epic #6900).
	CheckedAt time.Time
}

// RunStarter starts the run of one target of a fire with vars (a per-run copy) and the
// fire's fan-out id. ErrGrantRunRefused marks a target the grant could not open a run
// for.
type RunStarter interface {
	StartRun(ctx context.Context, target string, vars map[string]interface{}, fanoutID string) (*workflow.WorkflowExecution, error)
}

// eventTenantKey keys the tenant trusted ingress code mapped an event to.
type eventTenantKey struct{}

// WithEventTenant returns ctx carrying tenantID, the client tenant trusted ingress code
// (a connector that mapped an event to a tenant) resolved for the event it fires a
// trigger for. Nothing sets it from a payload. A fire whose context carries one runs only
// in that tenant, and only when it is one of the trigger's resolved scope tenants.
func WithEventTenant(ctx context.Context, tenantID string) context.Context {
	return context.WithValue(ctx, eventTenantKey{}, tenantID)
}

// EventTenant returns the event tenant ctx carries (WithEventTenant), if any.
func EventTenant(ctx context.Context) (string, bool) {
	tenantID, ok := ctx.Value(eventTenantKey{}).(string)
	return tenantID, ok
}

// runNowKey marks the context of a run now (ExecuteTrigger): the fire is started by the
// authenticated caller the context names, not by a schedule, webhook or SIEM event. The
// FireAuthorizer reads it (IsRunNow) to check that caller.
type runNowKey struct{}

// withRunNow returns ctx marked as a run now by its authenticated caller.
func withRunNow(ctx context.Context) context.Context {
	return context.WithValue(ctx, runNowKey{}, true)
}

// runNowCaller is the authenticated person of a run now, "" for any other fire.
func runNowCaller(ctx context.Context) string {
	if !IsRunNow(ctx) {
		return ""
	}
	return extractPrincipalFromContext(ctx)
}

// IsRunNow reports whether ctx is a run now (ExecuteTrigger): a person asked for the
// fire, and the context names that person.
func IsRunNow(ctx context.Context) bool {
	v, _ := ctx.Value(runNowKey{}).(bool)
	return v
}

// ErrGrantRunRefused is a target's start refused because its grant run could not be
// opened (the grant's open-run cap, or an event already bound to another tenant).
var ErrGrantRunRefused = errors.New("grant run refused")

// FireDroppedTenant is a tenant left out of one fire, and why.
type FireDroppedTenant struct {
	Tenant string `json:"tenant"`
	Reason string `json:"reason"`
}

// FireRefusal is a refused fire.
type FireRefusal struct {
	Reason string
	Stop   bool // Stop: the trigger must be stopped, not only this run
	// Publication says why the version the start runs does not verify, and which called
	// workflows to publish first, for a version_not_verified or calls_other_workflows
	// refusal; nil when the reason is about something else or the check could not say.
	Publication *workflow.PublicationState
	// Caller marks a refusal of the run-now caller, not of the trigger
	// (FireReasonRunNowNotPermitted): it is audited, not stored on the trigger, never
	// stops it, and Fire returns it as a forbidden SetupError.
	Caller bool
}

// FireRecord is the outcome of a trigger's last fire, stored on the trigger.
type FireRecord struct {
	At           time.Time           `json:"at"`
	Outcome      string              `json:"outcome"` // "started" | "refused" | "failed"
	Reason       string              `json:"reason,omitempty"`
	Targets      []string            `json:"targets,omitempty"`
	Dropped      []FireDroppedTenant `json:"dropped,omitempty"`
	ExecutionIDs []string            `json:"execution_ids,omitempty"`
	// Runs lists every target of an allowed fire with its execution ID and, for a start
	// that failed, error_reason; Targets and ExecutionIDs keep the simple lists.
	Runs []FireRun `json:"runs,omitempty"`
	// FanoutID names the fan-out record (workflow.RunFanout) of a fan-out fire.
	FanoutID string `json:"fanout_id,omitempty"`
	// Since is when the current run of fires with this same outcome and reason began:
	// the stored since when the previous record had the same outcome and reason, else
	// At. RecordTriggerFire computes it from the record it re-reads.
	Since time.Time `json:"since,omitempty"`
	// RunNowBy is the person who asked for a run now (ExecuteTrigger), started or
	// refused; empty for a schedule, webhook or SIEM fire. Set by the Firer from the
	// authenticated context, never from a request body.
	RunNowBy string `json:"run_now_by,omitempty"`
	// Kind is what fired the trigger: "manual" for a run now, else the trigger's type
	// (schedule, webhook, siem). Set by the Firer; empty on a record written before it
	// existed.
	Kind string `json:"kind,omitempty"`
	// RunsOmitted is how many runs of a wide fan-out a history entry (Trigger.RecentFires)
	// does not list; always 0 on LastFire.
	RunsOmitted int `json:"runs_omitted,omitempty"`
	// Publication is the refusal's FireRefusal.Publication: why the pinned version does
	// not verify and which called workflows to publish first. The pinned version is held
	// by the trigger's tenant, whose callers read the record.
	Publication *workflow.PublicationState `json:"publication,omitempty"`
	// ScheduleStopped: this fire made error_handling stop the trigger's schedule
	// (ScheduleFailures). Set by the Firer for the FireAuditor; it is not stored.
	ScheduleStopped bool `json:"-"`
	// decidedOn is UpdatedAt of the trigger the fire was decided on. It is not stored.
	decidedOn time.Time
	// effect, when set, receives what storing the record stopped. It is not stored.
	effect *fireEffect
}

// fireEffect is what storing a fire record stopped.
type fireEffect struct {
	stopped         bool // the trigger (FireRefusal.Stop, where applyStop applied it)
	scheduleStopped bool // the schedule, by its error_handling
}

// report tells rec's effect what storing rec as written did, if the caller asked.
func (rec FireRecord) report(written *Trigger, stopped bool) {
	if rec.effect == nil || written == nil {
		return
	}
	rec.effect.stopped = stopped
	rec.effect.scheduleStopped = written.scheduleStopped() && written.ScheduleFailures.StoppedAt.Equal(rec.At)
}

// MaxRunsPerHistoryEntry caps the runs one history entry keeps.
const MaxRunsPerHistoryEntry = 20

// MaxRecentFires caps Trigger.RecentFires (fires, not runs). It equals the default limit of
// GET /api/v1/triggers/{id}/executions, which lists one entry per run: a fan-out fire
// has several, so the default limit can cut the oldest fires of a fan-out listing short.
const MaxRecentFires = 50

// FireKindManual is the Kind of a run now.
const FireKindManual = "manual"

// FireRun is one target of a fire and the run started there.
type FireRun struct {
	Tenant string `json:"tenant"`
	// ExecutionID is the run: the started one, or the refused one the engine recorded.
	ExecutionID string `json:"execution_id,omitempty"`
	ErrorReason string `json:"error_reason,omitempty"`
	// ErrorDetail is the refusal's sentence for a refused step or refused inputs, at most
	// 512 bytes; only LastFire keeps it.
	ErrorDetail string `json:"error_detail,omitempty"`
}

// FanoutRecorder stores the fan-out record of a trigger fan-out (workflow.RunFanoutStore).
type FanoutRecorder interface {
	Put(ctx context.Context, fanout *workflow.RunFanout) error
}

// StopRecord says why and when the trigger was stopped: by a fire, or by an
// administrator who revoked what its owner set up (StopReasonOwnerAccessRevoked).
type StopRecord struct {
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
	// By is the principal who stopped the trigger: the administrator of a revocation.
	// Empty for a stop a fire decided.
	By string `json:"by,omitempty"`
	// ResumeActive records that the trigger was active when it was stopped, so a claim
	// re-activates it; a trigger an administrator had disabled before it was stopped (a
	// revocation of an inactive trigger) stays inactive after a claim.
	ResumeActive bool `json:"resume_active,omitempty"`
	// DecidedOwner is the owner the stop decision was made for. It is not stored: a stop
	// is applied only while the stored trigger still has this owner, so a trigger
	// claimed between the decision and the write is not stopped.
	DecidedOwner string `json:"-"`
}

// FireRecorder stores the outcome of a fire on the trigger. A non-nil stop also stops
// the trigger: it becomes inactive and is unregistered from its handler.
type FireRecorder interface {
	RecordTriggerFire(ctx context.Context, triggerID string, rec FireRecord, stop *StopRecord) error
}

// FireLoader loads the trigger a fire is decided on, fresh from the durable store.
// It returns ErrTriggerGone when the trigger no longer exists.
type FireLoader interface {
	LoadTriggerForFire(ctx context.Context, triggerID string) (*Trigger, error)
}

// ErrTriggerGone is returned by FireLoader when the trigger no longer exists.
var ErrTriggerGone = errors.New("trigger no longer exists")

// FireAuditor records one fire in the audit trail. stopped is true when the fire
// stopped the trigger, as RecordTriggerFire applied it. ctx carries the event's tenant
// (EventTenant), if any, and does not end with the caller's request.
type FireAuditor interface {
	AuditTriggerFire(ctx context.Context, trig *Trigger, rec FireRecord, stopped bool) error
}

// RunEngine starts a workflow execution (workflow.Engine).
type RunEngine interface {
	ExecuteWorkflow(ctx context.Context, wf workflow.Workflow, variables map[string]interface{}) (*workflow.WorkflowExecution, error)
}

// FireRefusedError is the error of a refused fire. Its text names only the reason code;
// Publication is the refusal's FireRefusal.Publication and Tenant the trigger's tenant.
type FireRefusedError struct {
	Reason      string
	Publication *workflow.PublicationState
	Tenant      string
}

func (e *FireRefusedError) Error() string { return "trigger fire refused: " + e.Reason }

// FireRefusalReason returns the reason code of a refused fire, or "" when err is not one.
func FireRefusalReason(err error) string {
	var refused *FireRefusedError
	if errors.As(err, &refused) {
		return refused.Reason
	}
	return ""
}

// Firer runs one trigger fire. Authorizer is required: without it every fire is
// refused with authorization_unavailable. Recorder and Auditor are optional. When the
// Recorder is also a FireLoader (the trigger manager), the fire is decided on the
// trigger as stored now, never on the caller's copy.
type Firer struct {
	Authorizer FireAuthorizer
	Engine     RunEngine
	Recorder   FireRecorder
	Auditor    FireAuditor
	// Fanouts stores the fan-out record of a fan-out fire; nil stores none.
	Fanouts FanoutRecorder
}

var firerLogger = logging.ForModule("workflow.trigger.fire").WithField("component", "fire")

// Fire authorizes the trigger trig names and starts the pinned version in every target
// tenant. Only trig's ID is used: the trigger is re-read from the store and the private
// copy is authorized and run. It returns the first started execution. A refusal returns
// a *FireRefusedError; a refusal of a run-now caller (FireRefusal.Caller) returns a
// forbidden *SetupError and is audited without being stored on the trigger. The tenants
// and the version come only from the plan, never from data or the trigger's variables.
// A due time of a schedule that error_handling stopped is no fire: errScheduleStopped, with
// nothing recorded.
func (f *Firer) Fire(ctx context.Context, trig *Trigger, data map[string]interface{}) (*workflow.WorkflowExecution, error) {
	if trig == nil {
		return nil, &FireRefusedError{Reason: FireReasonAuthorizationUnavailable}
	}
	cur, err := f.load(ctx, trig)
	if errors.Is(err, ErrTriggerGone) {
		firerLogger.Warn("Trigger fire refused: the trigger no longer exists", "trigger_id", logging.RedactedID(trig.ID))
		return nil, &FireRefusedError{Reason: FireReasonTriggerNotActive}
	}
	if err != nil {
		firerLogger.Warn("Trigger fire refused: the trigger could not be read",
			"trigger_id", logging.RedactedID(trig.ID), "error", logging.SanitizeLogValue(err.Error()))
		c := *trig
		f.recordRefusal(ctx, &c, nil, &FireRefusal{Reason: FireReasonAuthorizationUnavailable})
		return nil, &FireRefusedError{Reason: FireReasonAuthorizationUnavailable}
	}
	if cur.scheduleStopped() && fireKind(ctx, cur) == string(TriggerTypeSchedule) {
		return nil, errScheduleStopped
	}
	plan, refusal := f.authorize(ctx, cur)
	if refusal != nil && refusal.Caller {
		return nil, f.refuseCaller(ctx, cur, refusal)
	}
	if refusal == nil {
		fan, err := f.beginFanout(ctx, cur, plan)
		if err == nil {
			return f.startPlan(ctx, cur, plan, fan, data)
		}
		firerLogger.Warn("Trigger fan-out record unavailable; nothing started",
			"trigger_id", logging.RedactedID(cur.ID), "error", logging.SanitizeLogValue(err.Error()))
		refusal = &FireRefusal{Reason: FireReasonRecordUnavailable}
	}
	f.recordRefusal(ctx, cur, plan, refusal)
	return nil, &FireRefusedError{Reason: refusal.Reason, Publication: refusal.Publication, Tenant: cur.TenantID}
}

// load returns a private copy of the trigger as stored now.
func (f *Firer) load(ctx context.Context, trig *Trigger) (*Trigger, error) {
	if loader, ok := f.Recorder.(FireLoader); ok {
		return loader.LoadTriggerForFire(ctx, trig.ID)
	}
	c := *trig
	return &c, nil
}

// startPlan starts plan's version in every target, one run per target; a failed start
// never stops the others. A fan-out fire (fanoutNeeded) gets a fan-out ID on every run
// and a durable fan-out record (FanoutRecorder), written before the first start, after
// each target and when complete. The fire record lists every target's run.
func (f *Firer) startPlan(ctx context.Context, trig *Trigger, plan *FirePlan, fan *workflow.RunFanout, data map[string]interface{}) (*workflow.WorkflowExecution, error) {
	rec := FireRecord{At: time.Now().UTC(), Targets: append([]string(nil), plan.Targets...), Dropped: plan.Dropped}
	if fan != nil {
		rec.FanoutID = fan.ID
	}
	var first *workflow.WorkflowExecution
	var startErr error
	for i, target := range plan.Targets {
		exec, err := f.startRunRecovered(trig, plan, target, workflow.DeepCopyValues(data), rec.FanoutID)
		run := fireRunOf(target, exec, err)
		rec.Runs = append(rec.Runs, run)
		f.recordFanoutTarget(ctx, fan, i, exec, err, run.ErrorReason)
		if err != nil {
			startErr = err
			continue
		}
		if first == nil {
			first = exec
		}
		rec.ExecutionIDs = append(rec.ExecutionIDs, exec.ID)
	}
	f.completeFanout(ctx, fan)
	rec.Outcome = FireOutcomeStarted
	if first == nil {
		rec.Outcome, rec.Reason = FireOutcomeFailed, failedFireReason(rec.Runs)
	}
	f.record(ctx, trig, rec, nil)
	if first == nil {
		return nil, startErr
	}
	return first, nil
}

// errStartPanicked is the start error of a target whose start panicked.
var errStartPanicked = errors.New("workflow start panicked")

// startRunRecovered is startRun with a panic in the start turned into a failed start of
// that target, so the other targets, the fan-out record, the fire record and the audit
// still complete.
func (f *Firer) startRunRecovered(trig *Trigger, plan *FirePlan, target string, data map[string]interface{}, fanoutID string) (exec *workflow.WorkflowExecution, err error) {
	defer func() {
		if r := recover(); r != nil {
			firerLogger.Error("Trigger run start panicked; target recorded as failed",
				"trigger_id", logging.RedactedID(trig.ID))
			exec, err = nil, errStartPanicked
		}
	}()
	return f.startRun(trig, plan, target, data, fanoutID)
}

// fireRunOf is one target's entry in the fire record.
func fireRunOf(target string, exec *workflow.WorkflowExecution, err error) FireRun {
	run := FireRun{Tenant: target}
	if exec != nil {
		run.ExecutionID = exec.ID
	}
	if err != nil {
		run.ErrorReason, run.ErrorDetail = startFailureOf(err)
	}
	return run
}

// fanoutNeeded reports whether a fire is a fan-out: its scope is not own, or it has more
// than one target.
func fanoutNeeded(trig *Trigger, plan *FirePlan) bool {
	return trig.EffectiveScopeMode() != ScopeModeOwn || len(plan.Targets) > 1
}

// beginFanout returns the fan-out record of a fan-out fire, stored with every target
// pending, or nil for a fire that is not a fan-out. It fails closed: no fan-out store, an
// id that cannot be created or a first write that fails is an error, and the caller
// starts nothing. Later updates of the record are best effort.
func (f *Firer) beginFanout(ctx context.Context, trig *Trigger, plan *FirePlan) (*workflow.RunFanout, error) {
	if !fanoutNeeded(trig, plan) {
		return nil, nil
	}
	if f.Fanouts == nil {
		return nil, errors.New("no fan-out store")
	}
	id, err := workflow.NewRunFanoutID()
	if err != nil {
		return nil, err
	}
	fan := &workflow.RunFanout{
		ID: id, WorkflowName: trig.WorkflowName, Version: plan.Version.SemanticVersion.String(),
		OriginTenant: trig.TenantID, StartedAt: time.Now().UTC(), State: workflow.RunFanoutStarting,
		StartedBy: workflow.RunInitiator{Kind: workflow.RunInitiatorTrigger, ID: trig.ID},
	}
	for _, target := range plan.Targets {
		fan.Targets = append(fan.Targets, workflow.RunFanoutTarget{TenantID: target, Status: workflow.RunFanoutTargetPending})
	}
	if err := f.Fanouts.Put(ctx, fan); err != nil {
		return nil, err
	}
	return fan, nil
}

// recordFanoutTarget records target i's start on fan, with the fire record's reason when
// it failed, and stores it.
func (f *Firer) recordFanoutTarget(ctx context.Context, fan *workflow.RunFanout, i int, exec *workflow.WorkflowExecution, err error, reason string) {
	if fan == nil {
		return
	}
	fan.Targets[i].RecordStart(exec, err, reason)
	f.putFanout(ctx, fan)
}

// completeFanout marks fan complete and stores it.
func (f *Firer) completeFanout(ctx context.Context, fan *workflow.RunFanout) {
	if fan == nil {
		return
	}
	fan.State = workflow.RunFanoutComplete
	f.putFanout(ctx, fan)
}

// putFanout stores fan; a failure is logged and never stops a run.
func (f *Firer) putFanout(ctx context.Context, fan *workflow.RunFanout) {
	if f.Fanouts == nil {
		return
	}
	if err := f.Fanouts.Put(ctx, fan); err != nil {
		firerLogger.Warn("Trigger fan-out record could not be stored",
			"fanout_id", logging.RedactedID(fan.ID), "error", logging.SanitizeLogValue(err.Error()))
	}
}

// RunWorkflow is the workflow a fire of trig starts from vw: the pinned version's
// workflow, with the trigger's timeout when it is shorter than the workflow's own. Every
// start path of a trigger fire (the owner start and a grant start) applies it.
func RunWorkflow(trig *Trigger, vw *workflow.VersionedWorkflow) workflow.Workflow {
	wf := vw.Workflow
	if trig.Timeout > 0 && (wf.Timeout == 0 || trig.Timeout < wf.Timeout) {
		wf.Timeout = trig.Timeout
	}
	return wf
}

// authorize asks the authorizer; a missing authorizer, or a plan with nothing to run,
// refuses (fail closed).
func (f *Firer) authorize(ctx context.Context, trig *Trigger) (*FirePlan, *FireRefusal) {
	if f.Authorizer == nil || f.Engine == nil {
		return nil, &FireRefusal{Reason: FireReasonAuthorizationUnavailable}
	}
	plan, refusal := f.Authorizer.AuthorizeTriggerFire(ctx, trig)
	if refusal != nil {
		return plan, refusal
	}
	if plan == nil || plan.Version == nil || len(plan.Targets) == 0 {
		return plan, &FireRefusal{Reason: FireReasonAuthorizationUnavailable}
	}
	if trig.EffectiveAuthorityKind() == AuthorityGrant && plan.Starter == nil {
		// A grant-authority trigger never starts through the plain engine start.
		return plan, &FireRefusal{Reason: FireReasonAuthorizationUnavailable}
	}
	return plan, nil
}

// RunOrigin is the origin of a run trig starts now (Epic #6900): the trigger, in its
// tenant, owned by the owner it fires for, under the set-up it fires with
// (AuthorizedAt), and by, the person who ran it now when that is not its owner (nil
// otherwise). A later set-up (a claim, an update, a delete and re-create) or disable
// ends the access of the runs it started before, also once enabled again.
func RunOrigin(trig *Trigger, by *business.RunOrigin, checkedAt time.Time) *business.RunOrigin {
	return &business.RunOrigin{Kind: business.RunOriginTrigger, ID: trig.ID, Tenant: trig.TenantID, Owner: trig.Owner,
		AuthorizedAt: trig.AuthorizedAt.UTC(), StartedAt: checkedAt.UTC(), By: by}
}

// startRun starts plan's version in target, attributed to the trigger's owner. The run is
// detached from the caller: it carries neither the caller's cancellation nor the
// caller's identity, only the target tenant, the version and the run record. The
// trigger's timeout bounds the run when it is shorter than the workflow's own.
func (f *Firer) startRun(trig *Trigger, plan *FirePlan, target string, data map[string]interface{}, fanoutID string) (*workflow.WorkflowExecution, error) {
	// A deep copy per run: no nested map or slice of the trigger's variables is shared
	// between the runs of two tenants (data is a per-run deep copy already).
	wf := RunWorkflow(trig, plan.Version)
	vars := workflow.DeepCopyValues(trig.Variables)
	for k, v := range withoutRunInputs(wf, data) {
		vars[k] = v
	}
	if plan.Starter != nil {
		exec, err := plan.Starter.StartRun(context.Background(), target, vars, fanoutID)
		if err != nil {
			firerLogger.Warn("Trigger run did not start",
				"trigger_id", logging.RedactedID(trig.ID), "error", logging.SanitizeLogValue(err.Error()))
		}
		return exec, err
	}
	owner := ""
	if plan.OwnerTenant != target {
		owner = plan.OwnerTenant
	}
	version := plan.Version.SemanticVersion.String()
	execCtx := context.WithValue(context.Background(), ctxkeys.TenantID, target)
	execCtx = workflow.WithExecutingVersionOwnedBy(execCtx, plan.Version, owner)
	execCtx = workflow.WithRunRecord(execCtx, workflow.RunRecord{
		StartedBy:   workflow.RunInitiator{Kind: workflow.RunInitiatorTrigger, ID: trig.ID},
		Authority:   workflow.RunAuthorityOwner,
		Version:     version,
		OwnerTenant: owner,
		FanoutID:    fanoutID,
		Origin:      RunOrigin(trig, plan.RunNowBy, plan.CheckedAt),
	})
	exec, err := f.Engine.ExecuteWorkflow(execCtx, wf, vars)
	if err != nil {
		firerLogger.Warn("Trigger run did not start",
			"trigger_id", logging.RedactedID(trig.ID), "error", logging.SanitizeLogValue(err.Error()))
		return exec, fmt.Errorf("failed to start workflow %q: %w", trig.WorkflowName, err)
	}
	return exec, nil
}

// withoutRunInputs returns data without the values that would set a run input of wf's
// script steps: every input a script step reads (its targets and parameter inputs, see
// workflow.RunInputSnapshot) and every param_<name>. A script step's targets and
// parameter values come only from the trigger's stored variables, which the set-up check
// admitted; the event data (a webhook payload or headers, a schedule's or SIEM event's
// fields, the body of a run now) never sets them. A workflow whose script steps read no
// run inputs keeps data as it is. data is the fire's per-run copy and is changed in place.
func withoutRunInputs(wf workflow.Workflow, data map[string]interface{}) map[string]interface{} {
	read := workflow.RunInputSnapshot(wf, data)
	if read == nil {
		return data
	}
	for k := range data {
		if _, isInput := read[k]; isInput || strings.HasPrefix(k, workflow.ScriptRunParamInputPrefix) {
			delete(data, k)
		}
	}
	return data
}

// refuseCaller audits the refusal of a run-now caller who may not trigger the run and
// returns the forbidden SetupError the caller is answered with. Nothing is stored on the
// trigger: the trigger itself was not refused, only this caller.
func (f *Firer) refuseCaller(ctx context.Context, trig *Trigger, refusal *FireRefusal) error {
	firerLogger.Warn("Trigger run now refused for its caller",
		"trigger_id", logging.RedactedID(trig.ID), "reason", logging.SanitizeLogValue(refusal.Reason))
	f.audit(ctx, trig, FireRecord{At: time.Now().UTC(), Outcome: FireOutcomeRefused, Reason: refusal.Reason, RunNowBy: runNowCaller(ctx)}, false)
	return NewSetupError(ErrSetupForbidden, refusal.Reason,
		"you may not start this trigger's workflow in a tenant it runs in")
}

// recordRefusal stores and audits a refused fire; a refusal with Stop also stops the
// trigger.
func (f *Firer) recordRefusal(ctx context.Context, trig *Trigger, plan *FirePlan, refusal *FireRefusal) {
	now := time.Now().UTC()
	rec := FireRecord{At: now, Outcome: FireOutcomeRefused, Reason: refusal.Reason, Publication: refusal.Publication}
	if plan != nil {
		rec.Dropped = plan.Dropped
	}
	var stop *StopRecord
	if refusal.Stop {
		stop = &StopRecord{Reason: refusal.Reason, At: now, DecidedOwner: trig.Owner}
	}
	firerLogger.Warn("Trigger fire refused",
		"trigger_id", logging.RedactedID(trig.ID), "reason", logging.SanitizeLogValue(refusal.Reason), "stopped", refusal.Stop)
	f.record(ctx, trig, rec, stop)
}

// record stores rec on the trigger and audits it. Failures are logged only: they never
// change what started or stopped.
func (f *Firer) record(ctx context.Context, trig *Trigger, rec FireRecord, stop *StopRecord) {
	rec.RunNowBy = runNowCaller(ctx)
	rec.Kind = fireKind(ctx, trig)
	rec.decidedOn = trig.UpdatedAt
	effect := &fireEffect{}
	rec.effect = effect
	if f.Recorder != nil {
		if err := f.Recorder.RecordTriggerFire(ctx, trig.ID, rec, stop); err != nil {
			firerLogger.Warn("Trigger fire could not be recorded on the trigger",
				"trigger_id", logging.RedactedID(trig.ID), "error", logging.SanitizeLogValue(err.Error()))
		}
	}
	rec.ScheduleStopped = effect.scheduleStopped
	f.audit(ctx, trig, rec, effect.stopped)
}

// audit audits rec. It runs detached from the caller and for at most setupTailTimeout, so
// the end of a run now's request does not cut its records short. A failure is logged only.
func (f *Firer) audit(ctx context.Context, trig *Trigger, rec FireRecord, stopped bool) {
	if f.Auditor == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), setupTailTimeout)
	defer cancel()
	if err := f.Auditor.AuditTriggerFire(ctx, trig, rec, stopped); err != nil {
		firerLogger.Warn("Trigger fire audit failed",
			"trigger_id", logging.RedactedID(trig.ID), "error", logging.SanitizeLogValue(err.Error()))
	}
}

// LoadTriggerForFire returns a private copy of the trigger as stored now, read fresh
// from the durable store and registered nowhere. When the record is gone it unregisters
// and drops this node's copy and returns ErrTriggerGone. A manager without persistence
// returns a copy of its in-memory trigger.
func (tm *TriggerManagerImpl) LoadTriggerForFire(ctx context.Context, triggerID string) (*Trigger, error) {
	if tm.triggerStore == nil {
		tm.mutex.RLock()
		defer tm.mutex.RUnlock()
		existing, ok := tm.triggers[triggerID]
		if !ok {
			return nil, ErrTriggerGone
		}
		c := *existing
		return &c, nil
	}
	record, err := tm.triggerStore.GetTrigger(ctx, triggerID)
	if errors.Is(err, business.ErrTriggerNotFound) {
		tm.dropLocalTrigger(ctx, triggerID)
		return nil, ErrTriggerGone
	}
	if err != nil {
		return nil, err
	}
	return triggerFromRecord(record)
}

// dropLocalTrigger unregisters and forgets this node's copy of a trigger the store no
// longer holds.
func (tm *TriggerManagerImpl) dropLocalTrigger(ctx context.Context, triggerID string) {
	tm.mutex.Lock()
	defer tm.mutex.Unlock()
	existing, ok := tm.triggers[triggerID]
	if !ok {
		return
	}
	tm.unregisterActiveLocked(ctx, existing, "failed to unregister deleted trigger")
	delete(tm.triggers, triggerID)
}

// fireRecordAttempts bounds the read-modify-write retries of RecordTriggerFire when the
// stored record changes between its read and its conditional write.
const fireRecordAttempts = 10

// RecordTriggerFire stores rec as the trigger's last fire, as a read-modify-write of the
// stored record: it re-reads the record, sets only LastFire (and, for a stop, Stopped
// and status inactive) on that fresh copy, and writes back only the status and the
// config payload through the store's conditional update (business.TriggerStateUpdater),
// which applies only to the record as read, never re-creates a deleted one and never
// touches credentials. A record changed in between is re-read and retried; after
// fireRecordAttempts the fire record is dropped. A store without the conditional update
// gets no write at all. The store I/O runs outside the manager lock; the lock is taken
// only to replace this node's entry. A stop is applied only while the stored trigger
// still has the owner the decision was made for, and only a stop changes UpdatedAt.
func (tm *TriggerManagerImpl) RecordTriggerFire(ctx context.Context, triggerID string, rec FireRecord, stop *StopRecord) error {
	tm.mutex.RLock()
	store := tm.triggerStore
	tm.mutex.RUnlock()
	if store == nil {
		tm.mutex.Lock()
		defer tm.mutex.Unlock()
		return tm.recordFireInMemoryLocked(ctx, triggerID, rec, stop)
	}
	updater, ok := store.(business.TriggerStateUpdater)
	if !ok {
		tm.logger.WarnCtx(ctx, "Trigger store cannot update a record conditionally; fire recorded on this node only",
			"trigger_id", logging.RedactedID(triggerID))
		tm.mutex.Lock()
		defer tm.mutex.Unlock()
		return tm.recordFireInMemoryLocked(ctx, triggerID, rec, stop)
	}
	written, stopped, err := tm.updateStoredState(ctx, store, updater, triggerID, func(stored *Trigger) (bool, bool) {
		return true, applyFireRecord(stored, rec, stop)
	})
	rec.report(written, stopped)
	if written != nil && written.scheduleStopped() && written.ScheduleFailures.StoppedAt.Equal(rec.At) {
		tm.logger.WarnCtx(ctx, "Schedule stopped by its error handling",
			"trigger_id", logging.RedactedID(triggerID), "failures_in_a_row", written.ScheduleFailures.Count)
	}
	if errors.Is(err, errStoredStateChanged) {
		return fmt.Errorf("trigger changed while its fire was recorded; fire record dropped")
	}
	return err
}

// stateApply changes the trigger as stored now (a fresh copy) and reports whether the
// change is to be written and whether it stops the trigger.
type stateApply func(stored *Trigger) (write, stopping bool)

// errStoredStateChanged: the stored record changed on every attempt of updateStoredState.
var errStoredStateChanged = errors.New("trigger changed while its state was written")

// updateStoredState is the conditional read-modify-write of a trigger's server-set state
// (its fire record and its stop): apply runs on the record as read now, and only the
// status and config payload are written back, through the store's conditional update,
// which never re-creates a deleted record. A record changed in between is re-read and
// retried up to fireRecordAttempts times (then errStoredStateChanged). It returns the
// trigger as written and whether the write stopped it; nil when the record is gone or
// apply wrote nothing. This node's copy mirrors a written change.
func (tm *TriggerManagerImpl) updateStoredState(ctx context.Context, store business.TriggerStore, updater business.TriggerStateUpdater, triggerID string, apply stateApply) (*Trigger, bool, error) {
	for attempt := 0; attempt < fireRecordAttempts; attempt++ {
		stored, stopping, written, err := writeTriggerState(ctx, store, updater, triggerID, apply)
		if err != nil || stored == nil {
			return nil, false, err
		}
		if written {
			tm.mutex.Lock()
			tm.mirrorFireRecordLocked(ctx, triggerID, stored, stopping)
			tm.mutex.Unlock()
			return stored, stopping, nil
		}
	}
	return nil, false, errStoredStateChanged
}

// writeTriggerState is one read-modify-write attempt. It returns the trigger as written,
// whether the write stops it and whether the conditional write applied; a nil trigger
// means the record is gone or apply chose not to write.
func writeTriggerState(ctx context.Context, store business.TriggerStore, updater business.TriggerStateUpdater, triggerID string, apply stateApply) (*Trigger, bool, bool, error) {
	record, err := store.GetTrigger(ctx, triggerID)
	if errors.Is(err, business.ErrTriggerNotFound) {
		return nil, false, false, nil
	}
	if err != nil {
		return nil, false, false, fmt.Errorf("failed to read trigger for its fire record: %w", err)
	}
	stored, err := triggerFromRecord(record)
	if err != nil {
		return nil, false, false, err
	}
	write, stopping := apply(stored)
	if !write {
		return nil, false, false, nil
	}
	payload, err := marshalTriggerConfig(stored)
	if err != nil {
		return nil, false, false, err
	}
	expected, newUpdatedAt := business.TriggerVersion{UpdatedAt: record.UpdatedAt}, time.Time{}
	switch {
	case stopping:
		newUpdatedAt = stored.UpdatedAt
	case stored.Type == TriggerTypeSchedule:
		// Another fire record can have counted a failure or stopped the schedule since the
		// read, which updated_at does not show. The other types keep no such state, and can
		// fire too often to compare what each fire wrote.
		expected.ConfigPayload = record.ConfigPayload
	}
	written, err := updater.UpdateTriggerState(ctx, record.ID, expected, string(stored.Status), payload, newUpdatedAt)
	return stored, stopping, written, err
}

// applyFireRecord sets rec, the failures in a row with it (countScheduledStart), and a stop
// when it still applies, on stored. It reports whether the trigger is being stopped.
func applyFireRecord(stored *Trigger, rec FireRecord, stop *StopRecord) bool {
	countScheduledStart(stored, rec)
	last := rec
	last.decidedOn, last.effect = time.Time{}, nil
	last.Since = last.At
	if prev := stored.LastFire; prev != nil && prev.Outcome == rec.Outcome && prev.Reason == rec.Reason && !prev.Since.IsZero() {
		last.Since = prev.Since
	}
	stored.LastFire = &last
	stored.RecentFires = prependFire(stored.RecentFires, historyEntry(last))
	return applyStop(stored, stop)
}

// applyStop sets stop on stored when it still applies: stored still has the owner the
// stop was decided for and its set-up was not revoked (a revocation is never replaced by
// another stop; only a claim lifts it). It makes the trigger inactive, records whether
// it was active (ResumeActive), stamps LastDisabledAt (a run started before it ends at
// its next step) and reports whether it stopped it.
func applyStop(stored *Trigger, stop *StopRecord) bool {
	if stop == nil || stop.DecidedOwner == "" || stored.Owner != stop.DecidedOwner || stored.Revoked() {
		return false
	}
	s := *stop
	s.DecidedOwner = ""
	s.ResumeActive = stored.Status == TriggerStatusActive
	stored.Stopped = &s
	stored.Status = TriggerStatusInactive
	// Microseconds: the PostgreSQL store keeps that precision, so this node's copy
	// compares equal to what was written. stored.UpdatedAt is still the value as read, the
	// one the conditional write replaces; the stop stores a later one so other nodes'
	// reconcile sees it even within one clock tick.
	stored.UpdatedAt = business.NextTriggerUpdatedAt(stored.UpdatedAt, time.Now().UTC().Truncate(time.Microsecond))
	stored.LastDisabledAt = stored.UpdatedAt
	return true
}

// prependFire returns history with rec first, cut to MaxRecentFires. It copies, so a
// copy of the trigger sharing the old slice is never changed.
//
// A refusal with the same reason, kind and run-now caller as the newest entry (also a
// refusal) replaces that entry
// and keeps its Since, so a trigger that is refused fire after fire holds one entry and
// cannot push real run history out.
func prependFire(history []FireRecord, rec FireRecord) []FireRecord {
	if head := history; len(head) > 0 && rec.Outcome == FireOutcomeRefused && head[0].Outcome == FireOutcomeRefused &&
		head[0].Reason == rec.Reason && head[0].Kind == rec.Kind && head[0].RunNowBy == rec.RunNowBy {
		if !history[0].Since.IsZero() {
			rec.Since = history[0].Since
		}
		next := append([]FireRecord(nil), history...)
		next[0] = rec
		return next
	}
	n := len(history) + 1
	if n > MaxRecentFires {
		n = MaxRecentFires
	}
	next := make([]FireRecord, 0, n)
	next = append(next, rec)
	return append(next, history[:n-1]...)
}

// historyEntry is rec as kept in the history: the per-run list (Runs) carries the targets
// and execution ids, so the two plain lists and the dropped tenants are not kept, and a
// wide fan-out keeps its first MaxRunsPerHistoryEntry runs with the number left out
// (RunsOmitted), to bound the stored payload. LastFire keeps the full record.
func historyEntry(rec FireRecord) FireRecord {
	rec.Targets, rec.ExecutionIDs, rec.Dropped = nil, nil, nil
	if len(rec.Runs) > MaxRunsPerHistoryEntry {
		rec.RunsOmitted = len(rec.Runs) - MaxRunsPerHistoryEntry
		rec.Runs = rec.Runs[:MaxRunsPerHistoryEntry]
	}
	rec.Runs = withoutDetails(rec.Runs)
	return rec
}

// fireKind is what fired trig under ctx.
func fireKind(ctx context.Context, trig *Trigger) string {
	if IsRunNow(ctx) {
		return FireKindManual
	}
	return string(trig.Type)
}

// mirrorFireRecordLocked replaces this node's entry with a copy carrying the written
// fire record and, for a stop, the stop and the inactive status; a stopped trigger is
// unregistered. The written UpdatedAt is not copied: this node's copy may be older than
// the record the stop was written on, so the next reconcile sees the difference and
// reloads the whole record rather than keep a stale copy under the new UpdatedAt (a
// conditional write decided on that copy would otherwise pass its compare). Caller
// holds tm.mutex.
func (tm *TriggerManagerImpl) mirrorFireRecordLocked(ctx context.Context, triggerID string, stored *Trigger, stopping bool) {
	existing, ok := tm.triggers[triggerID]
	if !ok {
		return
	}
	next := *existing
	next.LastFire = stored.LastFire
	next.RecentFires = stored.RecentFires
	next.ScheduleFailures = stored.ScheduleFailures
	if stopping {
		next.Stopped, next.Status = stored.Stopped, stored.Status
		next.LastDisabledAt = stored.LastDisabledAt
	}
	tm.triggers[triggerID] = &next
	if next.Status != existing.Status {
		tm.syncHandlerForStatus(ctx, existing, &next)
	}
}

// recordFireInMemoryLocked is RecordTriggerFire for a manager without persistence.
func (tm *TriggerManagerImpl) recordFireInMemoryLocked(ctx context.Context, triggerID string, rec FireRecord, stop *StopRecord) error {
	rec.report(tm.applyInMemoryLocked(ctx, triggerID, func(stored *Trigger) (bool, bool) {
		return true, applyFireRecord(stored, rec, stop)
	}))
	return nil
}

// applyInMemoryLocked is updateStoredState for this node's copy only (a manager without
// persistence): apply runs on a copy that replaces the entry when it writes. It returns
// the copy written, nil when there is none or apply wrote nothing, and whether it
// stopped the trigger. Caller holds tm.mutex.
func (tm *TriggerManagerImpl) applyInMemoryLocked(ctx context.Context, triggerID string, apply stateApply) (*Trigger, bool) {
	existing, ok := tm.triggers[triggerID]
	if !ok {
		return nil, false
	}
	next := *existing
	write, stopping := apply(&next)
	if !write {
		return nil, false
	}
	tm.triggers[triggerID] = &next
	if stopping {
		tm.syncHandlerForStatus(ctx, existing, &next)
	}
	return &next, stopping
}
