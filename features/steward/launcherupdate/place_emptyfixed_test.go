// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Not built on Windows yet: the Windows launcher-guard mechanism (rename-aside
// move, guard start and log, trusted-directory check) lands in its own slice,
// which enables these tests there.

//go:build !windows

package launcherupdate

import (
	"context"
	"fmt"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failMoveLeavingFixedPathEmpty makes the move of the new launcher fail the
// way a Windows rename-aside whose restore also failed does: nothing is left
// at the fixed path and the error is ErrFixedPathMayBeEmpty. alsoLosePrevious
// removes launchers/previous/ too, so Place cannot restore it either.
func failMoveLeavingFixedPathEmpty(t *testing.T, alsoLosePrevious bool) {
	wrapMove(t, func(func(Paths, string, string) error) func(Paths, string, string) error {
		return func(p Paths, _, _ string) error {
			require.NoError(t, os.Remove(p.LauncherPath))
			if alsoLosePrevious {
				require.NoError(t, os.Remove(p.PreviousPath()))
			}
			return fmt.Errorf("%w: test", ErrFixedPathMayBeEmpty)
		}
	})
}

func TestPlace_FixedPathMayBeEmptyRestoresPrevious(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &recordingSpawner{}
	failMoveLeavingFixedPathEmpty(t, false)

	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow)
	require.ErrorIs(t, err, ErrFixedPathMayBeEmpty)

	fixed, readErr := os.ReadFile(f.p.LauncherPath)
	require.NoError(t, readErr)
	assert.Equal(t, f.oldBytes, fixed, "previous is put back at the empty fixed path")
	assert.NoFileExists(t, f.p.PendingPath(), "a restored change is not pending")
	assert.Empty(t, sp.spawned(), "a restored launcher needs no guard")
}

func TestPlace_FixedPathMayBeEmptyAndRestoreFailsKeepsPending(t *testing.T) {
	f := newPlaceFixture(t)
	sp := &recordingSpawner{}
	failMoveLeavingFixedPathEmpty(t, true)

	err := Place(context.Background(), f.p, f.request("v1.1.0", "v1.0.0"), sp, fixedNow)
	require.ErrorIs(t, err, ErrFixedPathMayBeEmpty)
	assert.FileExists(t, f.p.PendingPath(), "pending.json stays")
	assert.Equal(t, []string{testStewardExe}, sp.spawned(),
		"a guard is started: its rollback retries the restore and restarts the service")
}
