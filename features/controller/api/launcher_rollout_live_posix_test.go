// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package api_test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// livePrivilege is what TestLiveStewardLauncherRollout must run as.
const livePrivilege = "root"

// writeLiveTokenFile writes token to path the way `cfgms-steward install
// --regtoken-file` accepts it: a regular file owned by the installing user (root)
// with no group or other permission bits.
func writeLiveTokenFile(t *testing.T, path, token string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(token+"\n"), 0o600))
	require.NoError(t, os.Chmod(path, 0o600))
}
