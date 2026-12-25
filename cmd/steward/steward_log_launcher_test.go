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
	launcherDir, logDir := known(t), t.TempDir()
	for range 2 {
		s := markedRun(launcherDir, logDir)
		s.keep(logLine("starting", nil))
		require.NoError(t, s.openDisk())
		assert.Empty(t, gaps(drain(t, s)))
		s.close()
	}
	loss, isKnown := storedLoss(t, launcherDir)
	assert.True(t, isKnown)
	assert.Zero(t, loss)
}

func storedLoss(t *testing.T, launcherDir string) (loss logoutbox.Loss, known bool) {
	t.Helper()
	mark, err := logoutbox.OpenMark(filepath.Join(launcherDir, memoryMarkDir))
	require.NoError(t, err)
	return mark.Loss()
}

// known returns a launcher log directory in which an earlier run said that nothing was lost.
func known(t *testing.T) (launcherDir string) {
	t.Helper()
	launcherDir = t.TempDir()
	mark, err := logoutbox.OpenMark(filepath.Join(launcherDir, memoryMarkDir))
	require.NoError(t, err)
	require.NoError(t, mark.Set(logoutbox.Loss{}))
	return launcherDir
}

// A run that could not leave its mark lost its log without a trace. The next run
// says that it does not know, also when its own log goes to disk, and once.
func TestMarkRun_WithoutAMarkNothingIsKnown(t *testing.T) {
	launcherDir, logDir := known(t), t.TempDir()
	mark := filepath.Join(launcherDir, memoryMarkDir, "mark")
	require.NoError(t, os.Remove(mark))
	require.NoError(t, os.MkdirAll(filepath.Join(mark, "in the way"), 0o700))
	markedRun(launcherDir, logDir).keep(logLine("never sent", nil))
	require.NoError(t, os.RemoveAll(mark))

	for _, want := range []int{1, 0} {
		s := markedRun(launcherDir, logDir)
		require.NoError(t, s.openDisk())
		assert.Len(t, gaps(drain(t, s)), want)
		s.close()
	}
}

// A mark that could not be written at the start is written as soon as it can be, so that
// a normal steward does not report the same gap at every start.
func TestMarkRun_WritesTheMarkLater(t *testing.T) {
	launcherDir, logDir := t.TempDir(), t.TempDir()
	mark := filepath.Join(launcherDir, memoryMarkDir, "mark")
	require.NoError(t, os.MkdirAll(filepath.Join(mark, "in the way"), 0o700))
	s := markedRun(launcherDir, logDir)
	require.NoError(t, s.openDisk())
	t.Cleanup(s.close)
	require.NoError(t, os.RemoveAll(mark))
	assert.Len(t, gaps(drain(t, s)), 1)
	loss, isKnown := storedLoss(t, launcherDir)
	assert.True(t, isKnown)
	assert.Zero(t, loss)
}

// Both losses are reported when a second one follows before the first was sent.
func TestMarkRun_TwoLossesWithANormalRunBetween(t *testing.T) {
	launcherDir, logDir := known(t), t.TempDir()
	first := markedRun(launcherDir, logDir)
	offline := markedRun(launcherDir, logDir)
	require.NoError(t, offline.openDisk())
	offline.close()
	markedRun(launcherDir, logDir).keep(logLine("never sent", nil))

	last := markedRun(launcherDir, logDir)
	got := gaps(drain(t, last))
	require.Len(t, got, 1)
	assert.True(t, first.started.Equal(got[0].From))
	assert.True(t, last.started.Equal(got[0].To))
}

// That a log was discarded is still said after a restart without a connection.
func TestMarkRun_DiscardedLogIsAGapAfterARestart(t *testing.T) {
	launcherDir, logDir := known(t), t.TempDir()
	run := func(owner string, bind func(error)) *stewardLog {
		s := markedRun(launcherDir, logDir)
		require.NoError(t, s.openDisk())
		s.keep(logLine("start of "+owner, nil))
		bind(s.Bind(owner))
		return s
	}
	run("steward-w", func(err error) { require.NoError(t, err) }).close()
	x := run("steward-x", func(err error) { require.ErrorIs(t, err, logoutbox.ErrDiscarded) })
	x.close()
	next := run("steward-x", func(err error) { require.NoError(t, err) })
	t.Cleanup(next.close)
	items := drain(t, next)
	require.Len(t, gaps(items), 1)
	assert.True(t, x.started.Equal(gaps(items)[0].From), "the lines of this run before its owner was known went too")
	assert.Equal(t, []string{"start of steward-x"}, texts(items))
}

// A gap that came after the batch was read is not taken for sent with it.
func TestStewardLog_CommitDoesNotDropANewerGap(t *testing.T) {
	s := newStewardLog("")
	require.NoError(t, s.Bind("steward-a"))
	s.keep(logLine("of a", nil))
	batch, err := s.Next(10)
	require.NoError(t, err)
	require.ErrorIs(t, s.Bind("steward-b"), logoutbox.ErrDiscarded)
	require.NoError(t, s.Commit(batch.Items[len(batch.Items)-1]))
	assert.Len(t, gaps(drain(t, s)), 1)
}

// The mark goes only when the disk has what was in memory.
func TestMarkRun_StaysWhileTheDiskHangs(t *testing.T) {
	s, _, release := stuckLog(t)
	launcherDir := known(t)
	s.openLauncher(launcherDir, logging.NewNoopLogger())
	s.keep(logLine("queued", nil))
	s.reading.Lock()
	require.NoError(t, s.updateMark())
	s.reading.Unlock()
	loss, _ := storedLoss(t, launcherDir)
	assert.True(t, s.started.Equal(loss.From))

	release()
	require.True(t, stored(s))
	s.close()
	loss, isKnown := storedLoss(t, launcherDir)
	assert.True(t, isKnown)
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
	assert.Equal(t, locked.started, gaps(items)[0].From, "x %v next %v", x.started, next.started)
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
	require.NoError(t, y.Bind("steward-y"))
	got := gaps(drain(t, y))
	require.Len(t, got, 1)
	assert.True(t, y.started.Equal(got[0].From))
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
