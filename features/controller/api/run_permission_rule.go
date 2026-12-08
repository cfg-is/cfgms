// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import "context"

// RunPermissionRefusal is why a script run may not hold a permission in a tenant
// (ADR-036 Amendment 3, points 2 and 5). The empty value means the run may hold it.
type RunPermissionRefusal string

const (
	// RunPermissionUnknown: the permission is not a known permission ID.
	RunPermissionUnknown RunPermissionRefusal = "unknown_permission"
	// RunPermissionNeverList: the permission is on runNeverListPermissions.
	RunPermissionNeverList RunPermissionRefusal = "never_list"
	// RunPermissionNeedsPresence: the permission's requirement in that tenant asks
	// for a presence tap.
	RunPermissionNeedsPresence RunPermissionRefusal = "needs_presence"
	// RunPermissionHeldForDecision: the permission is on runHeldForDecisionPermissions.
	RunPermissionHeldForDecision RunPermissionRefusal = "held_for_decision"
)

// runNeverListPermissions are the permissions no script run, schedule or trigger
// may hold, whatever its owner holds: the never list of ADR-036 Amendment 3 point 2
// ("config push, service control, terminal (remote shell), or the creation of a
// key or a grant"), read by action, not by permission name. Each entry names the
// never-list word it stands for.
var runNeverListPermissions = map[string]string{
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

// runHeldForDecisionPermissions are refused exactly like the never list, under their
// own reason. A founder decision on whether the never list of ADR-036 Amendment 3
// point 2 covers them is pending; they are refused until it arrives, and the answer
// changes only this list. Each entry names why it is held.
var runHeldForDecisionPermissions = map[string]string{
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

// runPermissionRefusal decides whether a script run in tenantID may hold
// permissionID. It refuses, in this order, an unknown permission, a never-list
// permission, a held-for-decision permission, and a permission whose requirement
// resolved for that tenant (the registry entry plus the tenant's assurance-policy
// overrides) asks for presence. AllowMachine and PresenceExemptRoutes do not lift the
// presence refusal: a permission with a presence requirement is refused whole.
//
// The rule refuses these by itself. It never relies on the assurance floor
// (requirePermission's Min check against a machine principal), so a later
// AllowMachine entry or a lowered Min cannot open a never-list or presence
// permission to a run. The error is a failed read of the tenant's assurance policy;
// callers fail closed on it.
func (s *Server) runPermissionRefusal(ctx context.Context, tenantID, permissionID string) (RunPermissionRefusal, error) {
	if !isKnownPermission(permissionID) {
		return RunPermissionUnknown, nil
	}
	if _, never := runNeverListPermissions[permissionID]; never {
		return RunPermissionNeverList, nil
	}
	if _, held := runHeldForDecisionPermissions[permissionID]; held {
		return RunPermissionHeldForDecision, nil
	}
	req, _, err := s.resolveAssuranceRequirement(ctx, tenantID, permissionID)
	if err != nil {
		return "", err
	}
	if req.RequireUserPresence {
		return RunPermissionNeedsPresence, nil
	}
	return "", nil
}

// RunPermissionFilter narrows a run's granted permissions to those a script run in
// the tenant may hold. The relay handler calls it on every relay call.
type RunPermissionFilter interface {
	RunGrantablePermissions(ctx context.Context, tenantID string, scope []string) ([]string, error)
}

// RunGrantablePermissions returns the entries of scope that runPermissionRefusal
// allows in tenantID, in order. The result is never nil, because a nil Permissions
// slice marks an implicit-admin principal. Any policy read error returns no
// permissions and the error.
func (s *Server) RunGrantablePermissions(ctx context.Context, tenantID string, scope []string) ([]string, error) {
	allowed := make([]string, 0, len(scope))
	for _, p := range scope {
		reason, err := s.runPermissionRefusal(ctx, tenantID, p)
		if err != nil {
			return nil, err
		}
		if reason == "" {
			allowed = append(allowed, p)
		}
	}
	return allowed, nil
}
