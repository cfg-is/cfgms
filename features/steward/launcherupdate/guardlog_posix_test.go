// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

//go:build !windows

package launcherupdate

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestOpenGuardLog_RefusesSymlink: guard.log is never opened through a
// symlink, so the guard cannot be made to append to another file.
func TestOpenGuardLog_RefusesSymlink(t *testing.T) {
	p := Paths{Root: t.TempDir()}
	require.NoError(t, os.MkdirAll(p.Dir(), 0o755))
	target := filepath.Join(t.TempDir(), "elsewhere")
	require.NoError(t, os.WriteFile(target, nil, 0o600))
	require.NoError(t, os.Symlink(target, GuardLogPath(p)))
	_, err := OpenGuardLog(p)
	require.Error(t, err)
}
