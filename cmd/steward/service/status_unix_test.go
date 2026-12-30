// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux || darwin

package service

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const statusTestURL = "https://ctrl.example.com:8443"

// checkDefinitionStatus checks what statusOf reports for a service definition file.
// generate is the function of this platform that install uses, and direct a
// definition that runs the steward without the launcher.
func checkDefinitionStatus(t *testing.T, statusOf func(path string) *ServiceStatus, generate func(tokenPath, controllerURL string) string, direct string) {
	t.Helper()
	const tokenPath = "/etc/cfgms/registration-token"
	statusFor := func(t *testing.T, content string) *ServiceStatus {
		t.Helper()
		path := filepath.Join(t.TempDir(), "definition")
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return statusOf(path)
	}

	t.Run("address given at install", func(t *testing.T) {
		status := statusFor(t, generate(tokenPath, statusTestURL))
		assert.True(t, status.Installed)
		require.NoError(t, status.ControllerURLErr)
		assert.Equal(t, statusTestURL, status.ControllerURL)
	})

	t.Run("no address given at install", func(t *testing.T) {
		status := statusFor(t, generate(tokenPath, ""))
		assert.True(t, status.Installed)
		require.NoError(t, status.ControllerURLErr)
		assert.Empty(t, status.ControllerURL)
	})

	t.Run("another form of definition is unreadable, not without an address", func(t *testing.T) {
		status := statusFor(t, direct)
		assert.True(t, status.Installed)
		assert.ErrorIs(t, status.ControllerURLErr, errDefinitionForm)
	})

	t.Run("no definition", func(t *testing.T) {
		status := statusOf(filepath.Join(t.TempDir(), "definition"))
		assert.False(t, status.Installed)
		assert.NoError(t, status.InstalledErr)
		assert.NoError(t, status.ControllerURLErr)
	})

	t.Run("without rights", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root reads through file modes")
		}
		dir := t.TempDir()
		path := filepath.Join(dir, "definition")
		require.NoError(t, os.WriteFile(path, []byte(generate(tokenPath, statusTestURL)), 0o000))
		status := statusOf(path)
		assert.True(t, status.Installed, "a definition that cannot be read is still installed")
		assert.ErrorIs(t, status.ControllerURLErr, fs.ErrPermission)

		closed := filepath.Join(dir, "closed")
		require.NoError(t, os.Mkdir(closed, 0o000))
		status = statusOf(filepath.Join(closed, "definition"))
		assert.ErrorIs(t, status.InstalledErr, fs.ErrPermission)
		assert.ErrorIs(t, status.ControllerURLErr, fs.ErrPermission)
	})
}
