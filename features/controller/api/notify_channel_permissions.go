// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

// notifyChannelPermissions are the permission IDs of the tenant notify channel
// registry (ADR-036 section 3). create and delete are in permissionAssurance, the
// read is not. No default role holds any of them. They are merged into
// knownPermissions by init, the way automationPermissions is, so the map literal
// stays as it is.
var notifyChannelPermissions = []string{
	"notify-channel:read",
	"notify-channel:create",
	"notify-channel:delete",
}

func init() {
	for _, p := range notifyChannelPermissions {
		knownPermissions[p] = true
	}
}
