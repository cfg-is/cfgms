// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"encoding/json"
	"errors"
	"strings"

	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// GitSyncGuard is the document guard the controller's git sync runs with
// (gitsync.WithDocumentGuard). It adds to LauncherDeclarationGuard the rule every new
// role config keeps: a role document whose selector carries a tenant path is refused
// (ParseNewRoleSelector). A role document is pruned as without a guard.
type GitSyncGuard struct{ LauncherDeclarationGuard }

// Guards reports whether documents under key go through the guard: role configs, and
// those LauncherDeclarationGuard guards.
func (g GitSyncGuard) Guards(key *cfgconfig.ConfigKey) bool {
	return holdsRoleConfig(key) || g.LauncherDeclarationGuard.Guards(key)
}

// PrepareStore refuses a role document whose selector carries a tenant path with
// ErrRoleSelectorTenantPath and returns every other role document as is. Any other
// document is judged by LauncherDeclarationGuard.
func (g GitSyncGuard) PrepareStore(key *cfgconfig.ConfigKey, current, next *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error) {
	if !holdsRoleConfig(key) {
		return g.LauncherDeclarationGuard.PrepareStore(key, current, next)
	}
	// Read as the resolver reads it: as JSON, whatever the entry's format. A document
	// that does not decode is no role to the resolver, which skips it.
	var rc storedRoleConfig
	if json.Unmarshal(next.Data, &rc) != nil {
		return next, nil
	}
	if _, err := ParseNewRoleSelector(rc.Selector); errors.Is(err, ErrRoleSelectorTenantPath) {
		return nil, err
	}
	return next, nil
}

// holdsRoleConfig reports whether the document under key is a role config. Case is ignored
// because a store on a case-insensitive file system keeps both spellings in one place.
func holdsRoleConfig(key *cfgconfig.ConfigKey) bool {
	return key != nil && strings.EqualFold(key.Namespace, roleConfigNamespace)
}
