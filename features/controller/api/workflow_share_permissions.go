// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import "github.com/cfgis/cfgms/pkg/session"

// workflowSharePermission gates PUT and DELETE /api/v1/workflows/{id}/share (ADR-036
// Amendment 3 point 7, Epic #6490): making a published workflow available to the
// descendants of the caller's tenant, and withdrawing it.
const workflowSharePermission = "workflow:share"

// workflowShareUnshareRoute is the route that withdraws a share. Removing availability is
// a de-escalation, so it takes no presence tap.
const workflowShareUnshareRoute = "DELETE /api/v1/workflows/{id}/share"

// workflowSharePermissions are merged into knownPermissions by init, as
// automationPermissions are, rather than appended to the map literal. No default role
// holds them.
var workflowSharePermissions = []string{workflowSharePermission}

func init() {
	for _, p := range workflowSharePermissions {
		knownPermissions[p] = true
	}
	// Sharing puts content in front of every descendant tenant, so a human decides it
	// with a tap and no API key may (AllowMachine is not set). Withdrawing a share is
	// exempt from the tap. The routes are registered by SetWorkflowHandler, which
	// validates the exemption (latePresenceExemptPermissions).
	permissionAssurance[workflowSharePermission] = Requirement{
		Min:                  session.AssuranceStrong,
		RequireUserPresence:  true,
		PresenceExemptRoutes: []string{workflowShareUnshareRoute},
	}
}
