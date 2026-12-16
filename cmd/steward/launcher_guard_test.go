// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package main

import (
	"errors"
	"fmt"
	"io"
	"runtime"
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

// TestCommandExitStatus: a guard error a restart cannot fix leaves the process
// with launcherupdate.GuardExitCannotRetry, which the Linux guard unit lists
// in RestartPreventExitStatus=, and with 0 on macOS, whose guard job launchd
// restarts on any unsuccessful exit; every other error exits 1.
func TestCommandExitStatus(t *testing.T) {
	assert.Equal(t, 1, commandExitStatus(errors.New("unknown command")))
	cannot := fmt.Errorf("%w: read pending change: bad json", launcherupdate.ErrGuardCannotRetry)
	want := launcherupdate.GuardExitCannotRetry
	if runtime.GOOS == "darwin" {
		want = 0
	}
	assert.Equal(t, want, commandExitStatus(cannot))
	assert.Equal(t, 1, commandExitStatus(fmt.Errorf("restore previous launcher: %w", errors.New("missing"))))
}
