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
	dir, remove, err := newStagingDir(base, "cfgms-test-*", func(string) error { called = true; return nil })
	require.Error(t, err)
	assert.ErrorIs(t, err, security.ErrUntrustedDirOwner)
	assert.Empty(t, dir)
	assert.False(t, called)
	remove()
	entries, err := os.ReadDir(base)
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing may be created in a refused base")
}
