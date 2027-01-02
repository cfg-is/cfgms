// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package trigger

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
)

// ADR-036 Amendment 3 (Epic #6490): every trigger records its owner, the tenants its
// runs may target, the authority its runs start under and a pinned workflow version. This
// file holds the stored types, their structural validation and the seams the
// controller fills in: a SetupAuthorizer that checks a person's right to set a
// trigger up, and a SetupAuditor that records every set-up action. The trigger
// package knows no accounts, tenants or grants; those checks live behind the seams.

// TriggerScopeMode names which tenants a trigger's runs may target.
type TriggerScopeMode string

const (
	// ScopeModeOwn targets only the trigger's own tenant (the default when Scope is nil).
	ScopeModeOwn TriggerScopeMode = "own"
	// ScopeModeTenants targets the explicit Tenants list.
	ScopeModeTenants TriggerScopeMode = "tenants"
	// ScopeModeClients targets the active direct child tenants of the trigger's tenant,
	// resolved at each fire (the clients of an MSP tenant), never the trigger's tenant.
	ScopeModeClients TriggerScopeMode = "clients"
)

// TriggerScope is the set of tenants a trigger's runs may target. It is set only by a
// person at set-up and never derived from workflow inputs, variables or payloads.
type TriggerScope struct {
	Mode    TriggerScopeMode `json:"mode" yaml:"mode"`
	Tenants []string         `json:"tenants,omitempty" yaml:"tenants,omitempty"`
}

// TriggerAuthorityKind names whose authority a trigger's runs start under.
type TriggerAuthorityKind string

const (
	// AuthorityOwner starts runs attributed to the trigger's owner (the default when Authority is nil).
	AuthorityOwner TriggerAuthorityKind = "owner"
	// AuthorityGrant starts runs under the named automation grant (ADR-036 section 3).
	AuthorityGrant TriggerAuthorityKind = "grant"
)

// TriggerAuthority is the authority a trigger's runs start under.
type TriggerAuthority struct {
	Kind    TriggerAuthorityKind `json:"kind" yaml:"kind"`
	GrantID string               `json:"grant_id,omitempty" yaml:"grant_id,omitempty"`
	// GrantTenant is the tenant the bound grant belongs to, found by the set-up check
	// and stored so each fire reads the grant directly. Server-set: never taken from a
	// request body.
	GrantTenant string `json:"grant_tenant,omitempty" yaml:"grant_tenant,omitempty"`
}

// Attention markers computed on returned triggers (never stored).
const (
	AttentionOwnerUnknown = "owner_unknown"
	AttentionNotPinned    = "not_pinned"
	// AttentionStopped marks a trigger that was stopped (Stopped is set), or whose schedule
	// error_handling stopped (StatusReason says so).
	AttentionStopped = "stopped"
	// AttentionScheduleOff marks an active trigger whose schedule is off (Schedule.Enabled is
	// false), so that no run starts at its times.
	AttentionScheduleOff = "schedule_off"
	// AttentionCannotRun marks a trigger that could not be set up to fire, or whose pinned
	// version a fire does not find (markVersionNotFound); StatusReason says why.
	AttentionCannotRun = "cannot_run"
	// AttentionAny is the list filter value matching a trigger with any marker; the REST list
	// also matches one whose pinned publication does not verify (listedTrigger.matchesAttention).
	AttentionAny = "any"
)

// SetupAction is the set-up action a SetupAuthorizer is asked about.
type SetupAction string

const (
	SetupActionCreate SetupAction = "create"
	SetupActionUpdate SetupAction = "update"
	SetupActionClaim  SetupAction = "claim"
)

// Sentinel kinds of a refused set-up. The REST handlers map them to 400, 403, 404,
// 409 and 503; a SetupError wraps one of them. ErrSetupCheckUnavailable is a check
// that could not be made (a store read failed): nothing was found wrong with the set-up.
var (
	ErrSetupInvalid            = errors.New("trigger set-up is invalid")
	ErrSetupForbidden          = errors.New("trigger set-up is not allowed")
	ErrScopeTenantUnavailable  = errors.New("a scope tenant is not available")
	ErrGrantUnavailable        = errors.New("the automation grant is not available")
	ErrNotTriggerOwner         = errors.New("caller is not the trigger owner")
	ErrSetupAuditUnavailable   = errors.New("trigger set-up could not be audited")
	ErrSetupCheckUnavailable   = errors.New("trigger set-up could not be checked")
	errSetupAuthorizerRequired = "this set-up requires a set-up authorizer"
)

// ErrScopeUnavailable is the one answer for a scope tenant that is malformed, unknown,
// outside the trigger's tenant or outside the caller's reach: it never says which.
var ErrScopeUnavailable = NewSetupError(ErrScopeTenantUnavailable, "scope_tenant_unavailable",
	"a tenant in the scope is not available")

// SetupError is a refused set-up: Kind is one of the sentinels above, Reason a stable
// code recorded in the audit event, and Message the text returned to the caller.
type SetupError struct {
	Kind    error
	Reason  string
	Message string
	// Publication says why the pinned version does not verify and which called workflows
	// to publish first; nil for a refusal about something else.
	Publication *workflow.PublicationState
}

func (e *SetupError) Error() string { return e.Message }
func (e *SetupError) Unwrap() error { return e.Kind }

// ReasonScheduleInvalid is the reason code of a schedule that cannot run.
const ReasonScheduleInvalid = "schedule_invalid"

// ReasonTriggerInvalid is the reason code of a trigger definition that is not valid in
// something other than its schedule.
const ReasonTriggerInvalid = "trigger_invalid"

// ReasonNotifyUnsupported is the reason code of a trigger that asks for a notification on an
// error, which no trigger sends.
const ReasonNotifyUnsupported = "notify_unsupported"

// NewSetupError returns a SetupError of the given kind.
func NewSetupError(kind error, reason, message string) *SetupError {
	return &SetupError{Kind: kind, Reason: reason, Message: message}
}

// setupReason returns the reason code of err, or "error".
func setupReason(err error) string {
	var se *SetupError
	if errors.As(err, &se) && se.Reason != "" {
		return se.Reason
	}
	return "error"
}

// SetupAuthorizer decides whether the person in ctx may perform action. proposed is the
// trigger as it would be stored (owner, tenant and set-up fields already set by the
// manager); stored is the current trigger for update and claim, nil for create. It
// returns nil to allow and a *SetupError to refuse. On allow it sets
// proposed.WorkflowHash to the content hash of the pinned version it checked.
type SetupAuthorizer interface {
	AuthorizeTriggerSetup(ctx context.Context, action SetupAction, proposed, stored *Trigger) error
}

// SetupAuditEvent is one trigger set-up action and its outcome.
type SetupAuditEvent struct {
	// Action is trigger.create, trigger.update, trigger.claim, trigger.delete,
	// trigger.enable, trigger.disable or trigger.revoke.
	Action  string
	Trigger *Trigger
	// Previous is the trigger an update or a claim replaced, nil for any other action. A
	// tenant only its scope covers is affected too: the trigger no longer runs there.
	Previous *Trigger
	// Settled is set when no answer of the auditor changes the outcome, and the affected
	// tenants must see it: a change that stays, or one recorded as done that was then not
	// made. An auditor records what it can of it. Without Settled, a successful action that
	// cannot be recorded in full is not made.
	Settled bool
	// Result is "success", "denied" or "failure".
	Result string
	// Reason is the refusal code of a denied event, the outcome of a failed one, and
	// the stop reason of a revocation.
	Reason string
	// NotMade is set for a Settled failure event of a change that was refused or undone, or
	// whose store write was not confirmed: the event does not tell the trigger's scope.
	NotMade bool
}

// Audit results of a SetupAuditEvent.
const (
	SetupAuditSuccess = "success"
	SetupAuditDenied  = "denied"
	// SetupAuditFailure: an action that could not be completed, as a revocation that could
	// not be written. The reason says when it is taken to stay (recordNotUndone).
	SetupAuditFailure = "failure"
)

// SetupAuditor records trigger set-up actions. The manager records a create before it
// stores the trigger, and an update or a claim once its write applied; it refuses or undoes
// the change when it cannot be recorded.
type SetupAuditor interface {
	RecordTriggerSetup(ctx context.Context, ev SetupAuditEvent) error
}

// ClaimRequest is the optional body of a claim: each non-empty field replaces the
// stored one.
type ClaimRequest struct {
	Scope           *TriggerScope     `json:"scope,omitempty"`
	Authority       *TriggerAuthority `json:"authority,omitempty"`
	WorkflowVersion string            `json:"workflow_version,omitempty"`
}

// TriggerClaimer is implemented by a trigger manager that supports claim.
type TriggerClaimer interface {
	ClaimTrigger(ctx context.Context, triggerID string, req *ClaimRequest) (*Trigger, error)
}

// EffectiveScopeMode returns the scope mode, own when unset.
func (t *Trigger) EffectiveScopeMode() TriggerScopeMode {
	if t.Scope == nil || t.Scope.Mode == "" {
		return ScopeModeOwn
	}
	return t.Scope.Mode
}

// EffectiveAuthorityKind returns the authority kind, owner when unset.
func (t *Trigger) EffectiveAuthorityKind() TriggerAuthorityKind {
	if t.Authority == nil || t.Authority.Kind == "" {
		return AuthorityOwner
	}
	return t.Authority.Kind
}

// ScopeTenants returns the tenants a scope names when it is stored: the trigger's own
// tenant for own, the explicit list for tenants, and none for clients (resolved at each
// fire) or a mode this release does not know.
func (t *Trigger) ScopeTenants() []string {
	switch t.EffectiveScopeMode() {
	case ScopeModeOwn:
		return []string{t.TenantID}
	case ScopeModeTenants:
		return append([]string(nil), t.Scope.Tenants...)
	}
	return nil
}

// attentionMarkers lists what an admin must look at on t.
func attentionMarkers(t *Trigger) []string {
	var out []string
	if t.Owner == "" {
		out = append(out, AttentionOwnerUnknown)
	}
	if t.WorkflowVersion == "" {
		out = append(out, AttentionNotPinned)
	}
	if t.Stopped != nil || t.scheduleStopped() {
		out = append(out, AttentionStopped)
	}
	if t.scheduleOff() {
		out = append(out, AttentionScheduleOff)
	}
	if t.StatusReason != "" {
		out = append(out, AttentionCannotRun)
	}
	return out
}

// scheduleOff reports whether t is an active schedule trigger whose schedule is off: the
// scheduler skips it until an update turns the schedule on.
func (t *Trigger) scheduleOff() bool {
	return t.Status == TriggerStatusActive && t.Type == TriggerTypeSchedule && t.Schedule != nil && !t.Schedule.Enabled
}

// markVersionNotFound marks t, an answered copy, as one that cannot run because a fire finds
// no version to run, with why, after any reason t has: a schedule that error_handling stopped
// would not run again when a person only starts it.
func markVersionNotFound(t *Trigger, why string) {
	if !slices.Contains(t.Attention, AttentionCannotRun) {
		t.Attention = append(slices.Clone(t.Attention), AttentionCannotRun)
	}
	if t.StatusReason != "" {
		why = t.StatusReason + ". Also, " + why
	}
	t.StatusReason = why
}

// clearComputed clears the fields of t that are computed on read, which a caller never
// sets and the store never holds.
func clearComputed(t *Trigger) {
	t.Ownerless, t.Attention, t.StatusReason = false, nil, ""
	t.ErrorHandling = withFailures(t.ErrorHandling, 0)
}

// withFailures is a copy of h that answers failures in a row, nil for a nil h. The trigger
// shares h with the scheduler, so it is never changed in place.
func withFailures(h *TriggerErrorHandling, failures int) *TriggerErrorHandling {
	if h == nil {
		return nil
	}
	c := *h
	c.CurrentConsecutiveFailures = failures
	return &c
}

// loadedErrorHandling is the stored h as the trigger acts on it. An earlier release stored a
// notification that refuseErrorNotify refuses now: such a trigger sends none and goes on after
// an error, so it is loaded as one that continues, and an update can send back what was read.
func loadedErrorHandling(h *TriggerErrorHandling) *TriggerErrorHandling {
	c := withFailures(h, 0)
	if c == nil {
		return nil
	}
	if c.OnError == TriggerErrorActionNotify {
		c.OnError = TriggerErrorActionContinue
	}
	c.NotificationChannels = nil
	return c
}

// readCopy returns the copy of t handed to callers, with the computed fields set and
// defaults filled in. Stored state is never mutated.
func readCopy(t *Trigger) *Trigger {
	c := *t
	// The fire history is listed by GetTriggerExecutions only; trigger responses carry
	// last_fire, as before.
	c.RecentFires = nil
	c.Ownerless = c.Owner == ""
	c.Attention = attentionMarkers(&c)
	c.ErrorHandling = withFailures(c.ErrorHandling, c.ScheduleFailures.inARow())
	if c.scheduleStopped() {
		c.StatusReason = c.ScheduleFailures.stopSentence()
	}
	c.ScheduleFailures = nil
	if c.Scope == nil {
		c.Scope = &TriggerScope{Mode: ScopeModeOwn}
	} else {
		s := *c.Scope
		s.Tenants = append([]string(nil), s.Tenants...)
		c.Scope = &s
	}
	if c.Authority == nil {
		c.Authority = &TriggerAuthority{Kind: AuthorityOwner}
	} else {
		a := *c.Authority
		c.Authority = &a
	}
	return &c
}

// matchesAttention reports whether t matches the attention filter value.
func matchesAttention(t *Trigger, want string) bool {
	if want == "" {
		return true
	}
	markers := attentionMarkers(t)
	if want == AttentionAny {
		return len(markers) > 0
	}
	for _, m := range markers {
		if m == want {
			return true
		}
	}
	return false
}

// ValidAttentionFilter reports whether v is an accepted ?attention= value.
func ValidAttentionFilter(v string) bool {
	return slices.Contains([]string{AttentionOwnerUnknown, AttentionNotPinned, AttentionStopped, AttentionScheduleOff, AttentionCannotRun, AttentionAny}, v)
}

// scopeTenantIDPattern is the path-safe form of a tenant id in a scope.
var scopeTenantIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,254}$`)

func invalidSetup(reason, format string, args ...interface{}) error {
	return NewSetupError(ErrSetupInvalid, reason, fmt.Sprintf(format, args...))
}

// invalidDefinition refuses a trigger definition with the field and the reason, which may
// quote what was sent.
func invalidDefinition(format string, args ...interface{}) error {
	return NewSetupError(ErrSetupInvalid, ReasonTriggerInvalid, capDetail(fmt.Sprintf(format, args...)))
}

// refuseErrorNotify refuses a notification on an error (on_error notify, or channels): a
// trigger sends none.
func refuseErrorNotify(h *TriggerErrorHandling) error {
	switch {
	case h == nil:
		return nil
	case h.OnError == TriggerErrorActionNotify:
		return invalidSetup(ReasonNotifyUnsupported, "error_handling.on_error notify is not supported: a trigger sends no notification; use continue, pause or disable")
	case len(h.NotificationChannels) != 0:
		return invalidSetup(ReasonNotifyUnsupported, "error_handling.notification_channels is not supported: a trigger sends no notification")
	}
	return nil
}

// validateSetupFields checks the set-up fields of t structurally. It knows nothing
// about tenants, accounts or grants.
func validateSetupFields(t *Trigger) error {
	if err := validateScope(t.Scope); err != nil {
		return err
	}
	if err := validateAuthority(t.Authority); err != nil {
		return err
	}
	if t.WorkflowVersion != "" {
		if _, err := workflow.ParseSemanticVersion(t.WorkflowVersion); err != nil {
			return invalidSetup("version_invalid", "workflow_version must be an exact semantic version")
		}
	}
	return nil
}

func validateScope(s *TriggerScope) error {
	if s == nil {
		return nil
	}
	switch s.Mode {
	case ScopeModeOwn, ScopeModeClients:
		if len(s.Tenants) != 0 {
			return invalidSetup("scope_tenants_unexpected", "scope tenants are allowed only with mode %q", ScopeModeTenants)
		}
		return nil
	case ScopeModeTenants:
	default:
		return invalidSetup("scope_mode_invalid", "scope mode must be own, tenants or clients")
	}
	return validateScopeTenants(s.Tenants)
}

// validateScopeTenants checks an explicit tenants list: non-empty, capped, every id
// path-safe and no id twice.
func validateScopeTenants(tenants []string) error {
	if len(tenants) == 0 {
		return invalidSetup("scope_tenants_empty", "scope mode tenants requires at least one tenant")
	}
	if len(tenants) > workflow.MaxRunFanoutTargets {
		return invalidSetup("scope_tenants_too_many", "a scope names at most %d tenants", workflow.MaxRunFanoutTargets)
	}
	seen := make(map[string]struct{}, len(tenants))
	for _, id := range tenants {
		if !scopeTenantIDPattern.MatchString(id) || strings.Contains(id, "..") {
			// The same answer as an unknown tenant: a malformed id says nothing more.
			return ErrScopeUnavailable
		}
		if _, dup := seen[id]; dup {
			return invalidSetup("scope_tenant_duplicate", "a scope names a tenant more than once")
		}
		seen[id] = struct{}{}
	}
	return nil
}

func validateAuthority(a *TriggerAuthority) error {
	if a == nil {
		return nil
	}
	switch a.Kind {
	case AuthorityOwner:
		if a.GrantID != "" {
			return invalidSetup("authority_grant_unexpected", "grant_id is allowed only with authority kind grant")
		}
	case AuthorityGrant:
		if a.GrantID == "" {
			return invalidSetup("authority_grant_missing", "authority kind grant requires grant_id")
		}
		if !scopeTenantIDPattern.MatchString(a.GrantID) || strings.Contains(a.GrantID, "..") {
			return invalidSetup("authority_grant_invalid", "grant_id is not valid")
		}
	default:
		return invalidSetup("authority_kind_invalid", "authority kind must be owner or grant")
	}
	return nil
}

// setupFieldsEqual reports whether a and b carry the same owner, workflow, pinned version
// and content, scope and authority.
func setupFieldsEqual(a, b *Trigger) bool {
	if a.Owner != b.Owner || a.WorkflowName != b.WorkflowName || a.WorkflowVersion != b.WorkflowVersion ||
		a.WorkflowHash != b.WorkflowHash ||
		a.EffectiveScopeMode() != b.EffectiveScopeMode() || a.EffectiveAuthorityKind() != b.EffectiveAuthorityKind() {
		return false
	}
	return authorityGrantsEqual(a, b) &&
		slices.Equal(a.ScopeTenants(), b.ScopeTenants())
}

// authorityGrantsEqual reports whether a and b name the same grant when both carry an authority.
func authorityGrantsEqual(a, b *Trigger) bool {
	return a.Authority == nil || b.Authority == nil || a.Authority.GrantID == b.Authority.GrantID
}

// authorizeSetup runs the installed SetupAuthorizer. A manager without one (built by
// tests and by callers that do not install the controller's check) accepts a create or
// an update of an own-scope, owner-authority trigger with no person and no version
// check, but such a trigger never gets an owner or a pinned content hash, so the
// fire-time check refuses every fire of it (owner_unknown). A claim, any other scope and
// a grant authority are refused.
func (tm *TriggerManagerImpl) authorizeSetup(ctx context.Context, action SetupAction, proposed, stored *Trigger) error {
	if tm.setupAuthorizer == nil {
		if action == SetupActionClaim || proposed.EffectiveScopeMode() != ScopeModeOwn || proposed.EffectiveAuthorityKind() != AuthorityOwner {
			return NewSetupError(ErrSetupForbidden, "no_authorizer", errSetupAuthorizerRequired)
		}
		return nil
	}
	return tm.setupAuthorizer.AuthorizeTriggerSetup(ctx, action, proposed, stored)
}

// checkSetup validates and authorizes a create, update or claim and records the audit
// event before anything is stored. A refusal records a denied event (best effort); an
// allowed action that cannot be recorded is refused.
func (tm *TriggerManagerImpl) checkSetup(ctx context.Context, action SetupAction, proposed, stored *Trigger) error {
	if err := tm.authorizeSetupAudited(ctx, action, proposed, stored); err != nil {
		return err
	}
	if err := tm.recordSetupSuccess(ctx, action, proposed, nil); err != nil {
		tm.recordNotMade(ctx, action, proposed, nil, notMadeAuditFailed)
		return err
	}
	return nil
}

// Reasons of a failure event of recordNotMade and, for the last two, of recordNotUndone.
const (
	notMadeAuditFailed      = "audit_failed"
	notMadeStoreFailed      = "store_failed"
	notMadeRegisterFailed   = "register_failed"
	notUndoneAuditFailed    = "audit_failed_not_undone"
	notUndoneRegisterFailed = "register_failed_not_undone"
)

// recordNotMade records that a change was not made although its success was, or may have been,
// recorded, under every tenant that success names.
func (tm *TriggerManagerImpl) recordNotMade(ctx context.Context, action SetupAction, proposed, previous *Trigger, reason string) {
	tm.recordSetupEvent(ctx, tm.setupAuditor, SetupAuditEvent{Action: "trigger." + string(action), Trigger: proposed,
		Previous: previous, Settled: true, Result: SetupAuditFailure, Reason: reason, NotMade: true})
}

// recordNotUndone records that a stored change could not be completed and that its undo was
// not confirmed, so it is taken to stay.
func (tm *TriggerManagerImpl) recordNotUndone(ctx context.Context, action SetupAction, written, previous *Trigger, reason string) {
	tm.recordSetupEvent(ctx, tm.setupAuditor, SetupAuditEvent{Action: "trigger." + string(action), Trigger: written,
		Previous: previous, Settled: true, Result: SetupAuditFailure, Reason: reason})
}

// authorizeSetupAudited is the set-up check without its success event: a refusal is
// audited as denied. An update and a claim record the success only once their
// conditional write applied (recordSetupSuccess).
func (tm *TriggerManagerImpl) authorizeSetupAudited(ctx context.Context, action SetupAction, proposed, stored *Trigger) error {
	err := validateSetupFields(proposed)
	if err == nil {
		err = refuseNodeTimezone(proposed, stored)
	}
	if err == nil {
		err = tm.authorizeSetup(ctx, action, proposed, stored)
	}
	if err != nil {
		tm.recordDenied(ctx, "trigger."+string(action), proposed, err)
	}
	return err
}

// recordSetupSuccess records a set-up action as done. It fails closed: an audit that
// cannot be recorded is ErrSetupAuditUnavailable, and the caller does not make (or
// undoes) the change. previous is the trigger an update or a claim replaced, else nil.
func (tm *TriggerManagerImpl) recordSetupSuccess(ctx context.Context, action SetupAction, proposed, previous *Trigger) error {
	auditAction := "trigger." + string(action)
	if tm.setupAuditor == nil {
		return nil
	}
	ev := SetupAuditEvent{Action: auditAction, Trigger: proposed, Previous: previous, Result: SetupAuditSuccess}
	if aerr := tm.setupAuditor.RecordTriggerSetup(ctx, ev); aerr != nil {
		tm.logger.ErrorCtx(ctx, "Trigger set-up audit failed; change refused",
			"trigger_id", logging.RedactedID(proposed.ID), "error", logging.SanitizeLogValue(aerr.Error()))
		return NewSetupError(ErrSetupAuditUnavailable, "audit_failed", "the change could not be audited and was not made")
	}
	return nil
}

// recordDenied records a refused set-up action. Failures are logged only.
func (tm *TriggerManagerImpl) recordDenied(ctx context.Context, action string, t *Trigger, cause error) {
	tm.recordSetupEvent(ctx, tm.setupAuditor, SetupAuditEvent{Action: action, Trigger: t, Result: SetupAuditDenied, Reason: setupReason(cause)})
}

// recordDone records a completed delete, enable or disable. Failures are logged only:
// these actions keep their existing behaviour.
func (tm *TriggerManagerImpl) recordDone(ctx context.Context, action string, t *Trigger) {
	tm.recordSetupEvent(ctx, tm.setupAuditor, SetupAuditEvent{Action: action, Trigger: t, Settled: true, Result: SetupAuditSuccess})
}

// recordSetupEvent records ev through auditor, the manager's set-up auditor read by the
// caller. It runs detached from the request (setupTailTimeout), so a client that goes away
// does not lose the record. Failures are logged only.
func (tm *TriggerManagerImpl) recordSetupEvent(ctx context.Context, auditor SetupAuditor, ev SetupAuditEvent) {
	if auditor == nil || ev.Trigger == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), setupTailTimeout)
	defer cancel()
	if err := auditor.RecordTriggerSetup(ctx, ev); err != nil {
		tm.logger.WarnCtx(ctx, "Trigger audit failed",
			"trigger_id", logging.RedactedID(ev.Trigger.ID), "error", logging.SanitizeLogValue(err.Error()))
	}
}

// SetSetupAuthorizer installs the set-up authorizer.
func (tm *TriggerManagerImpl) SetSetupAuthorizer(a SetupAuthorizer) {
	tm.mutex.Lock()
	defer tm.mutex.Unlock()
	tm.setupAuthorizer = a
}

// SetSetupAuditor installs the set-up auditor.
func (tm *TriggerManagerImpl) SetSetupAuditor(a SetupAuditor) {
	tm.mutex.Lock()
	defer tm.mutex.Unlock()
	tm.setupAuditor = a
}

// ClaimTrigger makes the caller the owner of triggerID after the full set-up check for
// the caller. It works for an ownerless trigger and for one owned by someone else. A
// claim inherits none of the previous owner's choices: req must pin a version, the scope
// and authority are reset to own and owner unless req names them, and the authorization
// record is the claimant's. A trigger the fire-time check stopped becomes active again;
// one an admin disabled stays inactive.
func (tm *TriggerManagerImpl) ClaimTrigger(ctx context.Context, triggerID string, req *ClaimRequest) (*Trigger, error) {
	tm.mutex.Lock()
	defer tm.mutex.Unlock()
	var claimed *Trigger
	err := tm.retryOnChangeLocked(func() error {
		var err error
		claimed, err = tm.claimTriggerLocked(ctx, triggerID, req)
		return err
	})
	tm.recordLostCompare(ctx, SetupActionClaim, &Trigger{ID: triggerID, TenantID: extractTenantFromContext(ctx)}, err)
	return claimed, err
}

// claimTriggerLocked is one attempt of ClaimTrigger on this node's copy, reconciled from
// the store first. The write is conditional on the record the claim was decided on, so a
// claim lifts a revocation only when it read it. Caller holds tm.mutex.
func (tm *TriggerManagerImpl) claimTriggerLocked(ctx context.Context, triggerID string, req *ClaimRequest) (*Trigger, error) {
	_ = tm.reconcileFromStoreLocked(ctx) // logged there; this node's copy answers

	tenantID := extractTenantFromContext(ctx)
	base, err := tm.decisionBaseLocked(ctx, triggerID)
	if err != nil {
		return nil, err
	}
	existing := base.t
	if existing.TenantID != tenantID || tenantID == "" {
		return nil, ErrTriggerNotFound
	}
	principal := extractPrincipalFromContext(ctx)
	if principal == "" {
		return nil, NewSetupError(ErrSetupForbidden, "no_principal", "an authenticated person is required to claim a trigger")
	}
	if req == nil || req.WorkflowVersion == "" {
		err := invalidSetup("not_pinned", "a claim must pin a workflow_version")
		tm.recordDenied(ctx, "trigger."+string(SetupActionClaim), existing, err)
		return nil, err
	}
	next := claimedCopy(existing, req, principal, time.Now())
	if err := tm.authorizeSetupAudited(ctx, SetupActionClaim, next, existing); err != nil {
		return nil, err
	}
	// A schedule that cannot run does not refuse the claim, since only the owner can repair
	// it. The next reconcile loads such a trigger in error, and the answer says so.
	broken := refuseUnrunnable(next, next.Status)
	// A claim changes no credential: it keeps the stored credential references.
	claim := setupWrite{action: SetupActionClaim, rule: liftRevocation, plan: keepCredentials, inMemory: !base.fromStore && broken == nil}
	if err := tm.replaceTriggerLocked(ctx, base, next, claim); err != nil {
		return nil, err
	}
	markNotSetUp(next, broken)
	return tm.answeredCopy(next), nil
}

// claimedCopy is existing as claimed by principal at now with req applied.
func claimedCopy(existing *Trigger, req *ClaimRequest, principal string, now time.Time) *Trigger {
	next := *existing
	next.Scope, next.Authority, next.WorkflowHash = nil, nil, ""
	applyClaimRequest(&next, req)
	clearServerSetAuthority(&next)
	next.Owner = principal
	next.AuthorizedBy = principal
	next.AuthorizedAt = now
	next.UpdatedBy = principal
	next.UpdatedAt = now
	clearComputed(&next)
	// A fire only stops an active trigger, so a stop that is not a revocation resumes
	// whether or not it records ResumeActive (stops stored before the field existed).
	if existing.Stopped != nil && (existing.Stopped.ResumeActive || !existing.Revoked()) {
		// The fire-time check stopped it, or its set-up was revoked, while it was
		// active; the claimant's full set-up re-arms it. A trigger an administrator had
		// disabled before it was revoked stays disabled. Missed runs are never replayed.
		// The re-activation is stamped like any (Epic #6900).
		next.Status = TriggerStatusActive
		next.LastDisabledAt = now.UTC()
	}
	next.Stopped, next.ScheduleFailures = nil, nil
	carryScheduledAt(&next, existing)
	return &next
}

// clearServerSetAuthority drops a grant tenant a request named: only the set-up
// authorizer sets it. The authority is copied, never changed in place.
func clearServerSetAuthority(t *Trigger) {
	if t.Authority != nil && t.Authority.GrantTenant != "" {
		a := *t.Authority
		a.GrantTenant = ""
		t.Authority = &a
	}
}

// applyClaimRequest copies each set field of req over next.
func applyClaimRequest(next *Trigger, req *ClaimRequest) {
	if req == nil {
		return
	}
	if req.Scope != nil {
		s := *req.Scope
		next.Scope = &s
	}
	if req.Authority != nil {
		a := *req.Authority
		next.Authority = &a
	}
	if req.WorkflowVersion != "" {
		next.WorkflowVersion = req.WorkflowVersion
	}
}
