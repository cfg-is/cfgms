// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"strings"

	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/logging"
)

// The set-up grant of a schedule or trigger (ADR-036 Amendment 3, Epic #6621): the API
// permissions its script runs get. One function decides a permission in a tenant for an
// account, and the set-up check and the fire-time check both call it.

// SetupGrantRefusal is why the set-up grant of a schedule or trigger may not hold a
// permission in a tenant (ADR-036 Amendment 3, points 2 and 5). The empty value
// means it may. This rule binds set-up grants only: a run's relay serves its
// content's permission list (RunGrantablePermissions).
type SetupGrantRefusal string

const (
	// SetupGrantUnknown: the permission is not a known permission ID.
	SetupGrantUnknown SetupGrantRefusal = "unknown_permission"
	// SetupGrantNeverList: the permission is on setupGrantNeverListPermissions.
	SetupGrantNeverList SetupGrantRefusal = "never_list"
	// SetupGrantNeedsPresence: the permission's requirement in that tenant asks
	// for a presence tap.
	SetupGrantNeedsPresence SetupGrantRefusal = "needs_presence"
	// SetupGrantHeldForDecision: the permission is on setupGrantHeldForDecisionPermissions.
	SetupGrantHeldForDecision SetupGrantRefusal = "held_for_decision"
)

// setupGrantNeverListPermissions are the permissions no set-up grant may hold,
// whatever its owner holds: the never list of ADR-036 Amendment 3 point 2
// ("config push, service control, terminal (remote shell), or the creation of a
// key or a grant"), read by action, not by permission name. Each entry names the
// never-list word it stands for.
var setupGrantNeverListPermissions = map[string]string{
	"config:push":            "config push",
	"config:rollback":        "config push",
	"steward:write-config":   "config push",
	"steward:delete-config":  "config push", // changes the stored config a steward converges to
	"jobs:write":             "config push", // a batch job sends sync_config and can roll back to a chosen ref
	"reboot_window:override": "config push", // its PUT routes rewrite the steward's stored configuration

	"steward:service-control": "service control",

	"terminal:create": "terminal",

	"api-key:create":          "creation of a key or a grant",
	"automation-grant:create": "creation of a key or a grant",
	"trigger:create":          "creation of a key or a grant",
	"trigger:update":          "creation of a key or a grant",
	"tenant:crossing-grant":   "creation of a key or a grant",
}

// setupGrantHeldForDecisionPermissions are refused exactly like the never list,
// under their own reason. A founder decision on whether the never list of ADR-036 Amendment 3
// point 2 covers them is pending; they are refused until it arrives, and the answer
// changes only this list. Each entry names why it is held.
var setupGrantHeldForDecisionPermissions = map[string]string{
	"session:create":             "mints credentials or trust material",
	"enrolment-token:mint":       "mints credentials or trust material",
	"registration:create-token":  "mints credentials or trust material",
	"registration:rotate-token":  "mints credentials or trust material",
	"certificate:provision":      "mints credentials or trust material",
	"certificate:rotate":         "mints credentials or trust material",
	"steward:rotate-credentials": "mints credentials or trust material",

	"registration:approve":         "approves access",
	"registration:manage-ip-trust": "approves access",
	"refresh:approve":              "approves access",
	"steward:move-identity":        "approves access",
	"cli-login:approve":            "approves access",
	"operator-payload:sign":        "approves access",
	"workflow:approve":             "approves access",
	"steward:tamper-restore":       "approves access",

	"steward:tag:write": "changes which stored configuration applies to a steward",

	"steward:process-control": "imperative steward action",
	"steward:tamper-repair":   "imperative steward action",

	"tenant:manage":              "stores outside credentials",
	"notification:configure":     "stores outside credentials",
	"notification:configure-msp": "stores outside credentials",
}

// setupGrantRuleRefusal decides whether a set-up grant may hold permissionID in
// tenantID. It refuses, in this order, an unknown permission, a never-list
// permission, a held-for-decision permission, and a permission whose requirement
// resolved for that tenant (the registry entry plus the tenant's assurance-policy
// overrides) asks for presence. AllowMachine and PresenceExemptRoutes do not lift the
// presence refusal: a permission with a presence requirement is refused whole.
//
// The rule refuses these by itself. It never relies on the assurance floor
// (requirePermission's Min check against a machine principal), so a later
// AllowMachine entry or a lowered Min cannot open a never-list or presence
// permission to a set-up grant. The error is a failed read of the tenant's assurance
// policy; callers fail closed on it.
func (s *Server) setupGrantRuleRefusal(ctx context.Context, tenantID, permissionID string) (SetupGrantRefusal, error) {
	if !isKnownPermission(permissionID) {
		return SetupGrantUnknown, nil
	}
	if _, never := setupGrantNeverListPermissions[permissionID]; never {
		return SetupGrantNeverList, nil
	}
	if _, held := setupGrantHeldForDecisionPermissions[permissionID]; held {
		return SetupGrantHeldForDecision, nil
	}
	req, _, err := s.resolveAssuranceRequirement(ctx, tenantID, permissionID)
	if err != nil {
		return "", err
	}
	if req.RequireUserPresence {
		return SetupGrantNeedsPresence, nil
	}
	return "", nil
}

// setupGrantDecision is the answer of setupGrantPermissionDecision.
type setupGrantDecision int

const (
	// setupGrantAllowed: the rule allows the permission in the tenant and the account
	// holds it there.
	setupGrantAllowed setupGrantDecision = iota
	// setupGrantRuleRefused: the set-up grant rule refuses it (see the SetupGrantRefusal).
	setupGrantRuleRefused
	// setupGrantNotHeld: the rule allows it but the account does not hold it in the tenant.
	setupGrantNotHeld
)

// setupGrantPermissionDecision reports whether the set-up grant rule allows
// permission in tenantID (setupGrantRuleRefusal) and acct holds it there
// (accountMayActIn, the logic ownerMayRunIn applies to workflow:execute). The rule is
// asked first. An error is a failed policy or permission read; callers fail closed.
func (s *Server) setupGrantPermissionDecision(ctx context.Context, acct *account, tenantID, permission string) (setupGrantDecision, SetupGrantRefusal, error) {
	refusal, err := s.setupGrantRuleRefusal(ctx, tenantID, permission)
	if err != nil {
		return 0, "", err
	}
	if refusal != "" {
		return setupGrantRuleRefused, refusal, nil
	}
	held, err := s.accountMayActIn(ctx, acct, permission, tenantID)
	if err != nil {
		return 0, "", err
	}
	if !held {
		return setupGrantNotHeld, "", nil
	}
	return setupGrantAllowed, "", nil
}

// checkSetupGrant applies the set-up rule to t's set-up grant for the person acct: every
// permission must be allowed by the rule and held by the person in every tenant the
// trigger targets. The structural limits were checked before (validateSetupGrant).
func (a *triggerSetupAuthorizer) checkSetupGrant(ctx context.Context, acct *account, t *trigger.Trigger) error {
	if t.SetupGrant == nil || len(t.SetupGrant.Permissions) == 0 {
		return nil
	}
	unavailable := trigger.NewSetupError(trigger.ErrSetupGrantUnavailable, trigger.SetupReasonGrantUnavailable, "the set-up grant could not be checked")
	tenants, _, err := a.s.scopeCandidates(ctx, t)
	if err != nil || len(tenants) == 0 {
		return unavailable
	}
	for _, tenantID := range tenants {
		for _, perm := range t.SetupGrant.Permissions {
			d, refusal, err := a.s.setupGrantPermissionDecision(ctx, acct, tenantID, perm)
			if err != nil {
				return unavailable
			}
			if e := setupGrantRefusalError(d, refusal); e != nil {
				return e
			}
		}
	}
	return nil
}

// setupGrantRefusalError maps a decision to the set-up refusal, nil when allowed.
func setupGrantRefusalError(d setupGrantDecision, refusal SetupGrantRefusal) error {
	switch d {
	case setupGrantNotHeld:
		return trigger.NewSetupError(trigger.ErrSetupForbidden, trigger.SetupReasonGrantMissing, "you do not hold a permission of the set-up grant in a tenant the trigger targets")
	case setupGrantRuleRefused:
		switch refusal {
		case SetupGrantUnknown:
			return trigger.NewSetupError(trigger.ErrSetupInvalid, trigger.SetupReasonGrantUnknown, "the set-up grant names a permission that does not exist")
		case SetupGrantNeverList:
			return trigger.NewSetupError(trigger.ErrSetupForbidden, trigger.SetupReasonGrantNeverList, "a permission of the set-up grant can never be held by a script run")
		case SetupGrantNeedsPresence:
			return trigger.NewSetupError(trigger.ErrSetupForbidden, trigger.SetupReasonGrantNeedsPresence, "a permission of the set-up grant requires a presence tap")
		default:
			return trigger.NewSetupError(trigger.ErrSetupForbidden, trigger.SetupReasonGrantHeld, "a permission of the set-up grant is held back by the controller")
		}
	}
	return nil
}

// fireSetupGrant is the set-up-grant check of the one fire-time point
// (AuthorizeTriggerFire): for every target tenant of the plan, the rule must still allow
// each granted permission and the owner (acct, read fresh) must still hold it. A target
// that fails is dropped with the reason (setup_grant_not_allowed or
// setup_grant_permission_lost) and the others fire, as a target the owner may no longer
// run in is dropped (ADR-036 Amendment 3 point 6: one failure does not hide the others);
// with no target left the fire is refused. A policy or permission read error refuses the
// whole fire (fail closed) and leaves the plan's targets unchanged. It returns the
// verified permissions to carry onto the run, nil for a trigger without a grant.
func (s *Server) fireSetupGrant(ctx context.Context, acct *account, trig *trigger.Trigger, plan *trigger.FirePlan) ([]string, *trigger.FireRefusal) {
	if trig.SetupGrant == nil || len(trig.SetupGrant.Permissions) == 0 {
		return nil, nil
	}
	if trig.EffectiveAuthorityKind() != trigger.AuthorityOwner {
		// A set-up grant never goes with a grant authority (Amendment 3 point 8).
		return nil, fireRefused(trigger.FireReasonSetupGrantNotAllowed)
	}
	var kept []string
	var dropped []trigger.FireDroppedTenant
	for _, tenantID := range plan.Targets {
		reason, err := s.setupGrantTargetReason(ctx, acct, trig.SetupGrant.Permissions, tenantID)
		if err != nil {
			s.logger.Warn("Trigger fire: set-up grant check failed",
				"trigger_id", logging.RedactedID(trig.ID), "error", logging.SanitizeLogValue(err.Error()))
			return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
		}
		if reason != "" {
			dropped = append(dropped, trigger.FireDroppedTenant{Tenant: tenantID, Reason: reason})
			continue
		}
		kept = append(kept, tenantID)
	}
	plan.Targets, plan.Dropped = kept, append(plan.Dropped, dropped...)
	if len(kept) == 0 {
		return nil, fireRefused(noTargetReason(plan.Dropped))
	}
	return append([]string(nil), trig.SetupGrant.Permissions...), nil
}

// setupGrantTargetReason is the drop reason of tenantID for the set-up grant perms, ""
// when every permission is allowed there and held by acct. An error is a failed read.
func (s *Server) setupGrantTargetReason(ctx context.Context, acct *account, perms []string, tenantID string) (string, error) {
	for _, perm := range perms {
		d, _, err := s.setupGrantPermissionDecision(ctx, acct, tenantID, perm)
		if err != nil {
			return "", err
		}
		switch d {
		case setupGrantRuleRefused:
			return trigger.FireReasonSetupGrantNotAllowed, nil
		case setupGrantNotHeld:
			return trigger.FireReasonSetupGrantPermissionLost, nil
		}
	}
	return "", nil
}

// setupGrantAuditDetails adds the set-up grant of t to an audit detail map.
func setupGrantAuditDetails(d map[string]interface{}, t *trigger.Trigger) {
	if t.SetupGrant == nil {
		return
	}
	perms := make([]string, 0, len(t.SetupGrant.Permissions))
	for _, p := range t.SetupGrant.Permissions {
		perms = append(perms, logging.SanitizeLogValue(p))
	}
	d["setup_grant"] = strings.Join(perms, ",")
	d["setup_grant_set_by"] = logging.SanitizeLogValue(t.SetupGrant.SetBy)
	d["setup_grant_set_at"] = t.SetupGrant.SetAt.UTC().Format("2006-01-02T15:04:05Z07:00")
}
