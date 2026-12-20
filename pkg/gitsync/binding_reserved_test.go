// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package gitsync_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/gitsync"
)

// A binding may not sync into a namespace only a controller route writes: the
// permission lists a person sets on library content versions, the records of a
// person's tapped publish of a script version, content approvals and library
// approval modes.
func TestBindingStore_RefusesReservedNamespace(t *testing.T) {
	bindings, err := gitsync.NewBindingStore(t.TempDir())
	require.NoError(t, err)
	for _, ns := range []string{"content-permissions-script", "content-permissions-workflow", "content-permissions-", "content-publication", "content-approval", "content-library-mode", "Content-Library-Mode", "CONTENT-PUBLICATION", "Content-Permissions-Script"} {
		err := bindings.Add(gitsync.ScopeBinding{TenantPath: "root/msp-a", Namespace: ns, OriginURL: "https://git.example.invalid/repo.git"})
		require.ErrorIs(t, err, gitsync.ErrReservedNamespace, ns)
		_, found := bindings.Get("root/msp-a", ns)
		assert.False(t, found, ns)
	}
	require.NoError(t, bindings.Add(gitsync.ScopeBinding{TenantPath: "root/msp-a", Namespace: "policies", OriginURL: "https://git.example.invalid/repo.git"}))
}
