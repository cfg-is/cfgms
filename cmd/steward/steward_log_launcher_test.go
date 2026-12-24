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
	s.openLauncher(launcherDir, logging.NewNoopLogger())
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
	assert.True(t, released.started.Equal(got[0].To))

	later := markedRun(launcherDir, logDir)
	require.NoError(t, later.openDisk())
	t.Cleanup(later.close)
	assert.Empty(t, gaps(drain(t, later)))
}

// The gap covers every run that lost its log, but not one whose log was on disk.
func TestMarkRun_GapThatWasNotSentIsKept(t *testing.T) {
	launcherDir, logDir := t.TempDir(), t.TempDir()
	first := markedRun(launcherDir, logDir)
	markedRun(launcherDir, logDir).keep(logLine("never sent", nil))
	time.Sleep(2 * time.Millisecond)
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
	assert.True(t, offline.started.Equal(gaps(items)[0].To))
	assert.Equal(t, []string{"on disk"}, texts(items))
}

// What a locked run sent is not missing: the gap begins after it.
func TestMarkRun_GapBeginsAfterTheLastSentEntry(t *testing.T) {
	launcherDir, logDir := t.TempDir(), t.TempDir()
	locked := markedRun(launcherDir, logDir)
	time.Sleep(2 * time.Millisecond)
	sent := logLine("sent", nil)
	locked.keep(sent)
	drain(t, locked)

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
	loss, known := storedLoss(t, launcherDir)
	assert.True(t, known)
	assert.Zero(t, loss)
}

func storedLoss(t *testing.T, launcherDir string) (loss logoutbox.Loss, known bool) {
	t.Helper()
	mark, err := logoutbox.OpenMark(filepath.Join(launcherDir, memoryMarkDir))
	require.NoError(t, err)
	return mark.Loss()
}

// The first run under a launcher does not know what an earlier one lost, and neither
// does one that follows a run that could not leave its mark.
func TestMarkRun_WithoutAMarkNothingIsKnown(t *testing.T) {
	launcherDir, logDir := t.TempDir(), t.TempDir()
	first := markedRun(launcherDir, logDir)
	first.keep(logLine("locked", nil))
	assert.Len(t, gaps(drain(t, first)), 1)

	disk := markedRun(launcherDir, logDir)
	require.NoError(t, disk.openDisk())
	drain(t, disk)
	disk.close()
	_, known := storedLoss(t, launcherDir)
	require.True(t, known)

	// Something in the place of the temporary file: the mark cannot be written.
	inTheWay := filepath.Join(launcherDir, memoryMarkDir, "cursor.tmp")
	require.NoError(t, os.MkdirAll(filepath.Join(inTheWay, "x"), 0o700))
	markedRun(launcherDir, logDir).keep(logLine("never sent", nil))
	require.NoError(t, os.RemoveAll(inTheWay))

	next := markedRun(launcherDir, logDir)
	next.keep(logLine("locked again", nil))
	assert.Len(t, gaps(drain(t, next)), 1)
}

// The mark goes only when the disk has what was in memory.
func TestMarkRun_StaysWhileTheDiskHangs(t *testing.T) {
	s, _, release := stuckLog(t)
	launcherDir := t.TempDir()
	s.openLauncher(launcherDir, logging.NewNoopLogger())
	s.keep(logLine("queued", nil))
	s.reading.Lock()
	s.updateMark()
	s.reading.Unlock()
	loss, _ := storedLoss(t, launcherDir)
	assert.True(t, s.started.Equal(loss.From))

	release()
	require.True(t, stored(s))
	s.close()
	loss, known := storedLoss(t, launcherDir)
	assert.True(t, known)
	assert.Zero(t, loss)
}

// A host that got a new identity: what its new steward lost while locked is a gap from
// then on, although the disk still holds the log of the earlier one.
func TestMarkRun_LossOfANewIdentity(t *testing.T) {
	launcherDir, logDir := t.TempDir(), t.TempDir()
	x := markedRun(launcherDir, logDir)
	require.NoError(t, x.openDisk())
	_ = x.Bind("steward-x")
	x.keep(logLine("of x", nil))
	x.close()

	locked := newStewardLog("")
	locked.openLauncher(launcherDir, logging.NewNoopLogger())
	require.NoError(t, locked.Bind("steward-y"))
	locked.keep(logLine("never sent", nil))

	next := markedRun(launcherDir, logDir)
	require.NoError(t, next.openDisk())
	t.Cleanup(next.close)
	require.ErrorIs(t, next.Bind("steward-y"), logoutbox.ErrDiscarded)
	items := drain(t, next)
	require.Len(t, gaps(items), 1)
	assert.True(t, locked.started.Equal(gaps(items)[0].From))
	assert.Empty(t, texts(items))
}

// The loss of one steward does not tell the next one when that ran.
func TestMarkRun_LossOfAnEarlierIdentityIsNotShown(t *testing.T) {
	launcherDir, logDir := t.TempDir(), t.TempDir()
	x := markedRun(launcherDir, logDir)
	_ = x.Bind("steward-x")
	x.keep(logLine("of x", nil))

	y := markedRun(launcherDir, logDir)
	require.NoError(t, y.openDisk())
	t.Cleanup(y.close)
	bound := time.Now()
	require.NoError(t, y.Bind("steward-y"))
	got := gaps(drain(t, y))
	require.Len(t, got, 1)
	assert.False(t, got[0].From.Before(bound))
}

// What the launcher wrote under an earlier identity is not sent as that of the next,
// also when neither ever had a connection.
func TestBindStored_NamesTheOwnerOfTheLaunchersLog(t *testing.T) {
	launcherDir := t.TempDir()
	w, err := logoutbox.OpenWriter(launcherDir, logoutbox.Limits{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = w.Close() })
	require.NoError(t, w.Append(logoutbox.Entry{Time: time.Now(), Message: "of x"}))
	markedRun(launcherDir, "").bindStored(&StewardIdentity{StewardID: "steward-x"}, logging.NewNoopLogger())

	y := markedRun(launcherDir, "")
	y.bindStored(&StewardIdentity{StewardID: "steward-y"}, logging.NewNoopLogger())
	batch, err := y.launcher.Next(10)
	require.NoError(t, err)
	assert.Empty(t, texts(batch.Items))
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
