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
// runs may target, the authority it runs under and a pinned workflow version. This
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

// TriggerAuthorityKind names whose authority a trigger's runs act under.
type TriggerAuthorityKind string

const (
	// AuthorityOwner runs on the owner's authority (the default when Authority is nil).
	AuthorityOwner TriggerAuthorityKind = "owner"
	// AuthorityGrant runs under the named automation grant (ADR-036 section 3).
	AuthorityGrant TriggerAuthorityKind = "grant"
)

// TriggerAuthority is the authority a trigger's runs act under.
type TriggerAuthority struct {
	Kind    TriggerAuthorityKind `json:"kind" yaml:"kind"`
	GrantID string               `json:"grant_id,omitempty" yaml:"grant_id,omitempty"`
	// GrantTenant is the tenant the bound grant belongs to, found by the set-up check
	// and stored so each fire reads the grant directly. Server-set: never taken from a
	// request body.
	GrantTenant string `json:"grant_tenant,omitempty" yaml:"grant_tenant,omitempty"`
}

// SetupGrant is the API permissions a trigger's script runs get, chosen by the person
// who set the trigger up. SetBy and SetAt are server-stamped: values in a request body
// are ignored.
type SetupGrant struct {
	Permissions []string  `json:"permissions" yaml:"permissions"`
	SetBy       string    `json:"set_by,omitempty" yaml:"set_by,omitempty"`
	SetAt       time.Time `json:"set_at,omitempty" yaml:"set_at,omitempty"`
}

// MaxSetupGrantPermissions caps the permissions of one set-up grant.
const MaxSetupGrantPermissions = 32

// Reason codes of a refused set-up grant. The first three are structural (400); the
// controller's set-up check adds the policy ones.
const (
	SetupReasonGrantTooMany       = "setup_grant_too_many"
	SetupReasonGrantPermissionBad = "setup_grant_permission_invalid"
	SetupReasonGrantWithAuthority = "setup_grant_with_grant_authority"
	SetupReasonGrantUnknown       = "setup_grant_unknown_permission" // 400
	SetupReasonGrantNeverList     = "setup_grant_never_list"         // 403
	SetupReasonGrantNeedsPresence = "setup_grant_needs_presence"     // 403
	SetupReasonGrantHeld          = "setup_grant_permission_held"    // 403
	SetupReasonGrantMissing       = "setup_grant_permission_missing" // 403
	SetupReasonGrantOwnerOnly     = "setup_grant_owner_only"         // 403 (run-now)
	SetupReasonGrantUnavailable   = "setup_grant_unavailable"        // 503
)

// ErrSetupGrantUnavailable marks a set-up grant that could not be checked (a policy or
// permission read failed); the REST handlers answer 503.
var ErrSetupGrantUnavailable = errors.New("the set-up grant could not be checked")

// setupGrantPermissionPattern is the form of a permission ID in a set-up grant.
var setupGrantPermissionPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9:_-]{0,63}$`)

// validateSetupGrant checks a set-up grant structurally: at most
// MaxSetupGrantPermissions entries, each a well-formed permission ID, none twice, and
// not together with a grant authority.
func validateSetupGrant(t *Trigger) error {
	g := t.SetupGrant
	if g == nil || len(g.Permissions) == 0 {
		return nil
	}
	if len(g.Permissions) > MaxSetupGrantPermissions {
		return invalidSetup(SetupReasonGrantTooMany, "a set-up grant names at most %d permissions", MaxSetupGrantPermissions)
	}
	seen := make(map[string]struct{}, len(g.Permissions))
	for _, p := range g.Permissions {
		if !setupGrantPermissionPattern.MatchString(p) {
			return invalidSetup(SetupReasonGrantPermissionBad, "a set-up grant permission is empty or malformed")
		}
		if _, dup := seen[p]; dup {
			return invalidSetup(SetupReasonGrantPermissionBad, "a set-up grant names a permission more than once")
		}
		seen[p] = struct{}{}
	}
	if t.EffectiveAuthorityKind() == AuthorityGrant {
		return invalidSetup(SetupReasonGrantWithAuthority, "a set-up grant cannot be combined with an automation grant authority")
	}
	return nil
}

// normalizeSetupGrant makes an empty grant no grant and copies the permissions, so the
// stored value never aliases a request body. SetBy and SetAt are cleared: only
// stampSetupGrant sets them.
func normalizeSetupGrant(t *Trigger) {
	if t.SetupGrant == nil || len(t.SetupGrant.Permissions) == 0 {
		t.SetupGrant = nil
		return
	}
	t.SetupGrant = &SetupGrant{Permissions: slices.Clone(t.SetupGrant.Permissions)}
}

// stampSetupGrant records who set the grant and when. A grant equal to the stored one
// 's permissions is restamped by the manager; one whose set-up fields are all unchanged keeps the stored stamp (UpdateTrigger).
func stampSetupGrant(t *Trigger, principal string, now time.Time) {
	if t.SetupGrant != nil {
		t.SetupGrant.SetBy, t.SetupGrant.SetAt = principal, now.UTC()
	}
}

// setupGrantsEqual reports whether a and b grant the same permissions (order-free).
func setupGrantsEqual(a, b *SetupGrant) bool {
	if a == nil || b == nil {
		return a == b
	}
	pa, pb := slices.Clone(a.Permissions), slices.Clone(b.Permissions)
	slices.Sort(pa)
	slices.Sort(pb)
	return slices.Equal(pa, pb)
}

// Attention markers computed on returned triggers (never stored).
const (
	AttentionOwnerUnknown = "owner_unknown"
	AttentionNotPinned    = "not_pinned"
	// AttentionStopped marks a trigger a fire stopped (Stopped is set).
	AttentionStopped = "stopped"
	// AttentionAny is the list filter value matching a trigger with any marker.
	AttentionAny = "any"
)

// SetupAction is the set-up action a SetupAuthorizer is asked about.
type SetupAction string

const (
	SetupActionCreate SetupAction = "create"
	SetupActionUpdate SetupAction = "update"
	SetupActionClaim  SetupAction = "claim"
)

// Sentinel kinds of a refused set-up. The REST handlers map them to 400, 403, 404
// and 409; a SetupError wraps one of them.
var (
	ErrSetupInvalid            = errors.New("trigger set-up is invalid")
	ErrSetupForbidden          = errors.New("trigger set-up is not allowed")
	ErrScopeTenantUnavailable  = errors.New("a scope tenant is not available")
	ErrGrantUnavailable        = errors.New("the automation grant is not available")
	ErrNotTriggerOwner         = errors.New("caller is not the trigger owner")
	ErrSetupAuditUnavailable   = errors.New("trigger set-up could not be audited")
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
}

func (e *SetupError) Error() string { return e.Message }
func (e *SetupError) Unwrap() error { return e.Kind }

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
	// trigger.enable or trigger.disable.
	Action  string
	Trigger *Trigger
	// Result is "success" or "denied".
	Result string
	// Reason is the refusal code of a denied event.
	Reason string
}

// Audit results of a SetupAuditEvent.
const (
	SetupAuditSuccess = "success"
	SetupAuditDenied  = "denied"
)

// SetupAuditor records trigger set-up actions. For create, update and claim the
// manager records the event before storing the change and refuses the change if it
// cannot be recorded.
type SetupAuditor interface {
	RecordTriggerSetup(ctx context.Context, ev SetupAuditEvent) error
}

// ClaimRequest is the optional body of a claim: each non-empty field replaces the
// stored one.
type ClaimRequest struct {
	Scope           *TriggerScope     `json:"scope,omitempty"`
	Authority       *TriggerAuthority `json:"authority,omitempty"`
	WorkflowVersion string            `json:"workflow_version,omitempty"`
	// SetupGrant replaces the stored set-up grant; none removes it. Only Permissions is
	// read: the claimant is stamped as who set it.
	SetupGrant *SetupGrant `json:"setup_grant,omitempty"`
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
	if t.Stopped != nil {
		out = append(out, AttentionStopped)
	}
	return out
}

// readCopy returns the copy of t handed to callers, with the computed fields set and
// defaults filled in. Stored state is never mutated.
func readCopy(t *Trigger) *Trigger {
	c := *t
	c.Ownerless = c.Owner == ""
	c.Attention = attentionMarkers(&c)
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
	return v == AttentionOwnerUnknown || v == AttentionNotPinned || v == AttentionStopped || v == AttentionAny
}

// scopeTenantIDPattern is the path-safe form of a tenant id in a scope.
var scopeTenantIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,254}$`)

func invalidSetup(reason, format string, args ...interface{}) error {
	return NewSetupError(ErrSetupInvalid, reason, fmt.Sprintf(format, args...))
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
	if err := validateSetupGrant(t); err != nil {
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
	return authorityGrantsEqual(a, b) && setupGrantsEqual(a.SetupGrant, b.SetupGrant) &&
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
		if proposed.SetupGrant != nil {
			return NewSetupError(ErrSetupForbidden, "no_authorizer", errSetupAuthorizerRequired)
		}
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
	auditAction := "trigger." + string(action)
	err := validateSetupFields(proposed)
	if err == nil {
		err = tm.authorizeSetup(ctx, action, proposed, stored)
	}
	if err != nil {
		tm.recordDenied(ctx, auditAction, proposed, err)
		return err
	}
	if tm.setupAuditor == nil {
		return nil
	}
	if aerr := tm.setupAuditor.RecordTriggerSetup(ctx, SetupAuditEvent{Action: auditAction, Trigger: proposed, Result: SetupAuditSuccess}); aerr != nil {
		tm.logger.ErrorCtx(ctx, "Trigger set-up audit failed; change refused",
			"trigger_id", logging.RedactedID(proposed.ID), "error", logging.SanitizeLogValue(aerr.Error()))
		return NewSetupError(ErrSetupAuditUnavailable, "audit_failed", "the change could not be audited and was not made")
	}
	return nil
}

// recordDenied records a refused set-up action. Failures are logged only.
func (tm *TriggerManagerImpl) recordDenied(ctx context.Context, action string, t *Trigger, cause error) {
	if tm.setupAuditor == nil || t == nil {
		return
	}
	if err := tm.setupAuditor.RecordTriggerSetup(ctx, SetupAuditEvent{Action: action, Trigger: t, Result: SetupAuditDenied, Reason: setupReason(cause)}); err != nil {
		tm.logger.WarnCtx(ctx, "Trigger denied-event audit failed",
			"trigger_id", logging.RedactedID(t.ID), "error", logging.SanitizeLogValue(err.Error()))
	}
}

// recordDone records a completed delete, enable or disable. Failures are logged only:
// these actions keep their existing behaviour.
func (tm *TriggerManagerImpl) recordDone(ctx context.Context, action string, t *Trigger) {
	if tm.setupAuditor == nil || t == nil {
		return
	}
	if err := tm.setupAuditor.RecordTriggerSetup(ctx, SetupAuditEvent{Action: action, Trigger: t, Result: SetupAuditSuccess}); err != nil {
		tm.logger.WarnCtx(ctx, "Trigger audit failed",
			"trigger_id", logging.RedactedID(t.ID), "error", logging.SanitizeLogValue(err.Error()))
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
	tm.reconcileFromStoreLocked(ctx)

	tenantID := extractTenantFromContext(ctx)
	existing, exists := tm.triggers[triggerID]
	if !exists || existing.TenantID != tenantID || tenantID == "" {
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
	if err := tm.checkSetup(ctx, SetupActionClaim, next, existing); err != nil {
		return nil, err
	}
	if err := tm.replaceTriggerLocked(ctx, existing, next); err != nil {
		return nil, err
	}
	return readCopy(next), nil
}

// claimedCopy is existing as claimed by principal at now with req applied.
func claimedCopy(existing *Trigger, req *ClaimRequest, principal string, now time.Time) *Trigger {
	next := *existing
	next.Scope, next.Authority, next.WorkflowHash, next.SetupGrant = nil, nil, "", nil
	applyClaimRequest(&next, req)
	clearServerSetAuthority(&next)
	normalizeSetupGrant(&next)
	stampSetupGrant(&next, principal, now)
	next.Owner = principal
	next.AuthorizedBy = principal
	next.AuthorizedAt = now
	next.UpdatedBy = principal
	next.UpdatedAt = now
	next.Ownerless = false
	next.Attention = nil
	if existing.Stopped != nil {
		// The fire-time check stopped it; the claimant's full set-up re-arms it. Missed
		// runs are never replayed.
		next.Status = TriggerStatusActive
	}
	next.Stopped = nil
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
	if req.SetupGrant != nil {
		next.SetupGrant = &SetupGrant{Permissions: slices.Clone(req.SetupGrant.Permissions)}
	}
}
