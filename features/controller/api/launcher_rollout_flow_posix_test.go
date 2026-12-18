// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package api_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// trustedFlowLauncherRoot creates root and root/versions the way an install leaves
// them, so they pass the launcher guard's trusted-directory check: owned by this
// process and mode 0755 whatever the umask.
//
//duplication:justified features/steward/client/launcher_trust_posix_test.go -- trustedLauncherRoot is a _test.go helper of another package, which cannot be imported
func trustedFlowLauncherRoot(t *testing.T, root string) {
	t.Helper()
	for _, dir := range []string{root, filepath.Join(root, "versions")} {
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.Chmod(dir, 0o755)) //nolint:gosec // test: the guard requires 0755 directories
	}
}
