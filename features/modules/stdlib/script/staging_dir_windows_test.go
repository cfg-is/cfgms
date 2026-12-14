// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/security"
)

// TestNewStagingDir_RefusesBaseOwnedByUsers proves a staging directory is never
// created in a base that EnsureAdminOnlyDir refuses, as a staged script is not.
func TestNewStagingDir_RefusesBaseOwnedByUsers(t *testing.T) {
	base := stagingBaseOwnedBy(t, "O:BU")
	called := false
	dir, remove, err := newStagingDir(base, "cfgms-test-*", nil, func(string) error { called = true; return nil })
	require.Error(t, err)
	assert.ErrorIs(t, err, security.ErrUntrustedDirOwner)
	assert.Empty(t, dir)
	assert.False(t, called)
	remove()
	entries, err := os.ReadDir(base)
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing may be created in a refused base")
}

// TestNewStagingDir_SharedWithUserRefused proves a staging directory for a
// logged_in_user script is refused on Windows and nothing is created: an entry
// of the staging base that grants the session user access would fail the
// admin-only check every other staging call makes on the whole base.
func TestNewStagingDir_SharedWithUserRefused(t *testing.T) {
	base := stagingBaseOwnedBy(t, "O:BA")
	called := false
	runAs := &ExecutionUser{Name: "someone", UID: -1, GID: -1, SID: "S-1-5-21-1-2-3-1001"}
	dir, remove, err := newStagingDir(base, "cfgms-test-*", runAs, func(string) error { called = true; return nil })
	require.ErrorIs(t, err, errStagingShareUnsupported)
	assert.Empty(t, dir)
	assert.False(t, called)
	remove()
	entries, err := os.ReadDir(base)
	require.NoError(t, err)
	assert.Empty(t, entries)
}
