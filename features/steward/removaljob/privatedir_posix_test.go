// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package removaljob

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// privateDir is a folder only the test's account can change, whatever the umask.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700)) //nolint:gosec // test: a private folder
	return dir
}
