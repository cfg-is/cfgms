// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import "context"

// RunPermissionFilter turns a run's relay grant scope into the permissions of its
// relay principal. The relay handler calls it on every relay call.
type RunPermissionFilter interface {
	RunGrantablePermissions(ctx context.Context, tenantID string, scope []string) ([]string, error)
}

// RunGrantablePermissions returns the entries of scope that are known permission
// IDs, in order: a run's relay serves exactly its grant's scope (Epic #6900). The
// scope is its content's permission list, decided at dispatch (ContentAPIScope).
// The account that added an item to a list held it and gave a presence tap for
// that edit; a later editor may keep the item without holding it. No item is
// checked against an account again here, and none is refused for an assurance
// floor, a tenant's presence override or the kind of action it allows. An unknown
// ID ("*" included) is dropped. The result is never nil, because a nil Permissions
// slice marks an implicit-admin principal. It reads nothing, so it never fails;
// tenantID is part of the RunPermissionFilter contract.
func (s *Server) RunGrantablePermissions(_ context.Context, _ string, scope []string) ([]string, error) {
	allowed := make([]string, 0, len(scope))
	for _, p := range scope {
		if isKnownPermission(p) {
			allowed = append(allowed, p)
		}
	}
	return allowed, nil
}
