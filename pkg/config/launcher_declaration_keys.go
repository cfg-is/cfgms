// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package config

// IsLauncherDeclarationNamespace reports whether documents in namespace ns are ones the
// resolver reads a launcher declaration from (WithLauncherDeclarationStore): the tenant
// policy documents (TenantLevelConfigKey) and the steward's own document
// (stewardDocumentKey). The launcher fields of a document in any other namespace are
// never applied.
func IsLauncherDeclarationNamespace(ns string) bool {
	if ns == stewardDocumentKey("", "").Namespace {
		return true
	}
	for _, level := range []InheritanceLevel{LevelMSP, LevelClient, LevelGroup} {
		if key, ok := TenantLevelConfigKey(level, ""); ok && key.Namespace == ns {
			return true
		}
	}
	return false
}
