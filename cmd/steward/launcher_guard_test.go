// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package main

import (
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
)

// TestLauncherGuardCommand_RegisteredHiddenNoFlags: `cfgms-steward
// launcher-guard` resolves on the root command, is hidden from help and has
// no flags of its own; the guard is always started with fixed arguments.
func TestLauncherGuardCommand_RegisteredHiddenNoFlags(t *testing.T) {
	root := buildRootCommand()
	found, rest, err := root.Find([]string{launcherupdate.GuardSubcommand})
	require.NoError(t, err)
	require.NotNil(t, found)
	assert.Empty(t, rest)
	assert.Equal(t, "launcher-guard", found.Name())
	assert.True(t, found.Hidden, "launcher-guard must not appear in help")
	assert.False(t, found.HasAvailableLocalFlags(), "launcher-guard takes no flags")
}

// TestLauncherGuardCommand_RefusesArgs: extra arguments are refused before
// the guard runs.
func TestLauncherGuardCommand_RefusesArgs(t *testing.T) {
	cmd := buildLauncherGuardCommand()
	require.NotNil(t, cmd.Args)
	assert.Error(t, cmd.Args(cmd, []string{"extra"}))
	assert.NoError(t, cmd.Args(cmd, nil))

	root := buildRootCommand()
	root.SetArgs([]string{launcherupdate.GuardSubcommand, "extra"})
	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	err := root.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown command")
}
