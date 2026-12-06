// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import "github.com/cfgis/cfgms/pkg/session"

// triggerPermissions are the permissions that create and change a workflow trigger
// (ADR-036 Amendment 3, Epic #6490). They are separate from trigger:manage, which
// keeps the other trigger routes, so editing a workflow (workflow:write), creating or
// changing a trigger and running a workflow (workflow:execute) can each be granted
// alone. No permission implies another: an account that holds only trigger:manage
// cannot create or change a trigger. Creating or changing one also needs
// workflow:execute (WorkflowHandler.triggerWorkflowExecuteMiddleware).
//
// They are kept as a list merged into knownPermissions by init, for the reason
// automationPermissions is.
var triggerPermissions = []string{
	"trigger:create", // POST /api/v1/triggers
	"trigger:update", // PUT /api/v1/triggers/{id}, POST /api/v1/triggers/{id}/claim
}

func init() {
	for _, p := range triggerPermissions {
		knownPermissions[p] = true
		// Only a person creates or changes a trigger, with a fresh passkey tap. AllowMachine
		// is left false: an API key, which cannot tap, is refused on these routes even when
		// it holds the permission, as with automation-grant:create.
		permissionAssurance[p] = Requirement{Min: session.AssuranceStrong, RequireUserPresence: true}
	}
}
