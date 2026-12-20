// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// The namespaces holding a launcher declaration are exactly those of the documents the
// resolver reads it from.
func TestIsLauncherDeclarationNamespace(t *testing.T) {
	for _, ns := range []string{"stewards", "msp-policies", "client-policies", "group-policies"} {
		assert.True(t, IsLauncherDeclarationNamespace(ns), ns)
	}
	for _, ns := range []string{"", "cluster-policies", "role-policies", "policies", "Stewards", "stewards-x"} {
		assert.False(t, IsLauncherDeclarationNamespace(ns), ns)
	}
}
