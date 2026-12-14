// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package launcherupdate

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// stubTool writes a tiny executable that stands in for a fixed OS tool whose
// only job here is to report "forked, nothing else happened".
func stubTool(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	// #nosec G306 -- test tool must be executable.
	require.NoError(t, os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o755))
	return path
}

// systemd-run returns after the fork. A guard that never starts (no lock, no
// RestartedAt while pending.json exists) must make Spawn fail.
func TestSystemdSpawn_GuardThatNeverStartsIsAnError(t *testing.T) {
	root := t.TempDir()
	p := Paths{Root: root}
	trustDirs(t, p)
	require.NoError(t, WritePending(p, Pending{Version: "v2", SHA256: "x", PreviousSHA256: "y", PlacedAt: time.Now()}))
	s := systemdSpawner{
		root:       root,
		systemctl:  stubTool(t, "systemctl", `echo inactive; exit 3`),
		systemdRun: stubTool(t, "systemd-run", `exit 0`),
		startWait:  300 * time.Millisecond,
	}
	err := s.Spawn(context.Background(), filepath.Join(root, "versions", "v2", "cfgms-steward"))
	require.ErrorContains(t, err, "did not start")

	// RestartedAt recorded during the wait is the sign of a started guard.
	s.startWait = 5 * time.Second
	go func() {
		time.Sleep(100 * time.Millisecond)
		_ = WritePending(p, Pending{Version: "v2", SHA256: "x", PreviousSHA256: "y", PlacedAt: time.Now(), RestartedAt: time.Now()})
	}()
	require.NoError(t, s.Spawn(context.Background(), filepath.Join(root, "versions", "v2", "cfgms-steward")),
		"RestartedAt set by the new guard is the sign of a started guard")

	// A re-spawn finds RestartedAt set already: that alone is no sign.
	s.startWait = 300 * time.Millisecond
	err = s.Spawn(context.Background(), filepath.Join(root, "versions", "v2", "cfgms-steward"))
	require.ErrorContains(t, err, "did not start")
}
