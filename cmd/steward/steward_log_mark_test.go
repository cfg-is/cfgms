// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/logoutbox"
	"github.com/cfgis/cfgms/pkg/logging"
)

// markedRun is a new run of the steward under a launcher that logs to launcherDir.
func markedRun(launcherDir, logDir string) *stewardLog {
	s := newStewardLog(logDir)
	s.markRun(launcherDir, logging.NewNoopLogger())
	return s
}

func gaps(items []logoutbox.Item) (out []logoutbox.Gap) {
	for _, i := range items {
		if i.Gap != nil {
			out = append(out, *i.Gap)
		}
	}
	return out
}

// A locked steward that ends before its log was sent loses it. The next run says so,
// also when that one is not locked, and says it once.
func TestMarkRun_LostLogOfALockedRunIsAGap(t *testing.T) {
	launcherDir, logDir := t.TempDir(), t.TempDir()
	locked := markedRun(launcherDir, logDir)
	locked.keep(logLine("never sent", nil))

	released := markedRun(launcherDir, logDir)
	require.NoError(t, released.openDisk())
	require.True(t, released.Pending())
	got := gaps(drain(t, released))
	released.close()
	require.Len(t, got, 1)
	assert.Zero(t, got[0].Count, "how many is not known")
	assert.True(t, locked.started.Equal(got[0].From))
	assert.Equal(t, released.started, got[0].To)

	later := markedRun(launcherDir, logDir)
	require.NoError(t, later.openDisk())
	t.Cleanup(later.close)
	assert.Empty(t, gaps(drain(t, later)))
}

// The gap covers every run that ended before it could be sent.
func TestMarkRun_GapThatWasNotSentIsKept(t *testing.T) {
	launcherDir, logDir := t.TempDir(), t.TempDir()
	first := markedRun(launcherDir, logDir)
	markedRun(launcherDir, logDir).keep(logLine("never sent", nil))
	offline := markedRun(launcherDir, logDir)
	require.NoError(t, offline.openDisk())
	offline.keep(logLine("on disk", nil))
	offline.close()

	last := markedRun(launcherDir, logDir)
	require.NoError(t, last.openDisk())
	t.Cleanup(last.close)
	items := drain(t, last)
	require.Len(t, gaps(items), 1)
	assert.True(t, first.started.Equal(gaps(items)[0].From))
	assert.Equal(t, last.started, gaps(items)[0].To)
	assert.Equal(t, []string{"on disk"}, texts(items))
}

// What a locked run sent is not missing: the gap begins after it.
func TestMarkRun_GapBeginsAfterTheLastSentEntry(t *testing.T) {
	launcherDir, logDir := t.TempDir(), t.TempDir()
	locked := markedRun(launcherDir, logDir)
	time.Sleep(2 * time.Millisecond)
	sent := logLine("sent", nil)
	locked.keep(sent)
	items := drain(t, locked)
	assert.Empty(t, gaps(items), "no earlier run left a mark, so nothing is missing before this one")

	next := markedRun(launcherDir, logDir)
	got := gaps(drain(t, next))
	require.Len(t, got, 1)
	assert.True(t, sent.Timestamp.Equal(got[0].From))
}

// A run whose log goes to disk leaves no mark.
func TestMarkRun_NormalRunsShowNoGap(t *testing.T) {
	launcherDir, logDir := t.TempDir(), t.TempDir()
	for range 2 {
		s := markedRun(launcherDir, logDir)
		s.keep(logLine("starting", nil))
		require.NoError(t, s.openDisk())
		assert.Empty(t, gaps(drain(t, s)))
		s.close()
	}
	entries, err := os.ReadDir(filepath.Join(launcherDir, memoryMarkDir))
	require.NoError(t, err)
	assert.Empty(t, entries)
}

// Without a mark a run that sends from memory says what it does not know.
func TestMarkRun_CannotMark(t *testing.T) {
	launcherDir := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(launcherDir, nil, 0o600))
	for _, dir := range []string{"", launcherDir} {
		s := markedRun(dir, t.TempDir())
		s.keep(logLine("locked", nil))
		assert.Len(t, gaps(drain(t, s)), 1)
	}
}
