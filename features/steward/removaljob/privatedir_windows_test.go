// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"

	"github.com/cfgis/cfgms/features/steward/detachedjob"
	"github.com/cfgis/cfgms/pkg/testutil"
)

// privateDir is a folder of SYSTEM and Administrators alone.
func privateDir(t *testing.T) string {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated Windows token to give a folder to Administrators")
	}
	dir := testutil.LongTempDir(t)
	require.NoError(t, detachedjob.SecurePrivateDir(dir))
	return dir
}

func TestProgramFilesIsAnAcceptedParent(t *testing.T) {
	assert.NoError(t, checkParent(programFiles))
}
