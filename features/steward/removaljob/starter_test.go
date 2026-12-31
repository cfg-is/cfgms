// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/commands"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
)

// starterFixture is a Starter over a temp folder and a device.
type starterFixture struct {
	state, folder string
	job           *recordingJob
	s             *Starter
}

func newStarter(t *testing.T, exe string) *starterFixture {
	t.Helper()
	f := &starterFixture{state: newDevice(t), folder: filepath.Join(privateDir(t), "removal")}
	f.job = &recordingJob{state: f.state, folder: f.folder, fail: map[string]error{}}
	f.s = &Starter{
		Folder: f.folder, Job: f.job, Exe: exe, ControllerURL: controllerURL, CertStoreDir: certStoreDir, StewardID: func() (string, error) { return stewardID, nil },
		InstallerCAPath: smallProgram(t), Check: func() error { return nil }, StartWait: longWait, EndWait: longWait,
	}
	return f
}

// runsProcess makes the job's Start run the copy as a real process.
func (f *starterFixture) runsProcess(t *testing.T, mode string) func() *process {
	t.Helper()
	var p *process
	f.job.start = func() error {
		p = startProcess(t, f.state, f.folder, mode)
		return nil
	}
	return func() *process { return p }
}

// holdsLock makes the job's Start take job.lock, for tests with no job body.
func (f *starterFixture) holdsLock(t *testing.T) {
	t.Helper()
	f.job.start = func() error {
		holdLock(t, f.folder)
		return nil
	}
}

func testBinary(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	return exe
}

func TestStartRunsTheRemovalInTheJob(t *testing.T) {
	f := newStarter(t, testBinary(t))
	job := f.runsProcess(t, modeRun)

	release, _, err := f.s.Start(context.Background(), executionID)
	require.NoError(t, err)

	assert.Equal(t, []string{"stop", "unregister", "register", "start"}, f.job.calls(t))
	want, err := hashFile(testBinary(t))
	require.NoError(t, err)
	got, err := hashFile(CopyPath(f.folder))
	require.NoError(t, err)
	assert.Equal(t, want, got, "the copy is the program")
	m, err := loadMarker(f.folder)
	require.NoError(t, err)
	assert.Equal(t, executionID, m.ExecutionID)
	assert.Equal(t, controllerURL, m.ControllerURL)
	assert.Equal(t, stewardID, m.StewardID)
	assert.Equal(t, f.s.InstallerCAPath, m.InstallerCA)
	assert.Equal(t, StateAccepted, m.State)
	assert.FileExists(t, filepath.Join(f.state, "identity"), "the job waits for the release")

	release()
	release()
	job().wait(t)

	assert.Equal(t, []string{"ok"}, lines(t, filepath.Join(f.state, "result")))
	assert.NoFileExists(t, filepath.Join(f.state, "identity"))
	assert.NoFileExists(t, f.job.registration())
	assertCleaned(t, f.folder)
	all := reports(t, f.state)
	require.Len(t, all, 1)
	assert.Equal(t, executionID, all[0].ExecutionID)
	assert.Equal(t, stewardremoval.OutcomeFinished, all[0].Outcome)
	assert.Contains(t, all[0].Left, "a note of the device")
}

func TestASecondStartJoinsTheRunningJob(t *testing.T) {
	f := newStarter(t, testBinary(t))
	job := f.runsProcess(t, modeRun)
	_, _, err := f.s.Start(context.Background(), executionID)
	require.NoError(t, err)
	before := f.job.calls(t)

	release, _, err := f.s.Start(context.Background(), "exec-2")
	require.NoError(t, err)

	assert.Equal(t, before, f.job.calls(t), "nothing is registered again")
	m, err := loadMarker(f.folder)
	require.NoError(t, err)
	assert.Equal(t, executionID, m.ExecutionID)
	release()
	job().wait(t)
	assert.Len(t, reports(t, f.state), 1)
}

func TestStartWaitsForAJobThatEndsAfterAFailure(t *testing.T) {
	f := newStarter(t, smallProgram(t))
	require.NoError(t, os.Mkdir(f.folder, 0o700))
	m := testMarker()
	m.ExecutionID, m.State = "exec-old", StateFailed
	require.NoError(t, saveMarker(f.folder, m))
	unlock := holdLock(t, f.folder)
	f.holdsLock(t)

	f.s.EndWait = 200 * time.Millisecond //timing:justified -- the lock is held, so any bound ends the wait
	_, _, err := f.s.Start(context.Background(), executionID)
	require.ErrorContains(t, err, "still ending")
	assert.Empty(t, f.job.calls(t))

	f.s.EndWait = longWait
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		time.Sleep(3 * pollEvery)
		unlock()
	}()
	_, _, err = f.s.Start(context.Background(), executionID)
	<-ended
	require.NoError(t, err)
	got, err := loadMarker(f.folder)
	require.NoError(t, err)
	assert.Equal(t, executionID, got.ExecutionID)
}

func TestStartWaitsForAJobThatHasDeletedItsMarker(t *testing.T) {
	f := newStarter(t, smallProgram(t))
	require.NoError(t, os.Mkdir(f.folder, 0o700))
	holdLock(t, f.folder)
	f.holdsLock(t)
	f.s.EndWait = 200 * time.Millisecond //timing:justified -- the lock is held, so any bound ends the wait

	_, _, err := f.s.Start(context.Background(), executionID)

	require.ErrorContains(t, err, "still ending")
	assert.Empty(t, f.job.calls(t))
}

func TestStartReplacesWhatAnEarlierJobLeft(t *testing.T) {
	f := newStarter(t, smallProgram(t))
	outside := t.TempDir()
	keep := filepath.Join(outside, "keep")
	require.NoError(t, os.WriteFile(keep, nil, 0o600))
	require.NoError(t, os.Mkdir(f.folder, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(f.folder, goName), nil, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(f.folder, "old"), nil, 0o600))
	if err := os.Symlink(outside, filepath.Join(f.folder, "link")); err != nil {
		require.Equal(t, "windows", runtime.GOOS, err)
	}
	f.holdsLock(t)

	_, _, err := f.s.Start(context.Background(), executionID)
	require.NoError(t, err)

	assert.NoFileExists(t, filepath.Join(f.folder, "old"))
	assert.NoFileExists(t, filepath.Join(f.folder, goName), "an old release does not release the new job")
	assert.FileExists(t, keep, "no link is followed")
	got, err := os.ReadFile(CopyPath(f.folder))
	require.NoError(t, err)
	assert.Equal(t, "not started", string(got))
}

func TestStartRefusals(t *testing.T) {
	boom := errors.New("boom")
	cases := map[string]struct {
		change func(*starterFixture)
		id     string
		want   string
	}{
		"execution id":       {id: "../x", want: "invalid execution id"},
		"no address":         {change: func(f *starterFixture) { f.s.ControllerURL = "" }, want: "HTTPS address is not known"},
		"plain http":         {change: func(f *starterFixture) { f.s.ControllerURL = "http://controller.example" }, want: "HTTPS address is not known"},
		"no identity":        {change: func(f *starterFixture) { f.s.CertStoreDir = "certs" }, want: "identity folder"},
		"no steward id":      {change: func(f *starterFixture) { f.s.StewardID = func() (string, error) { return "", nil } }, want: "stored identity"},
		"unread identity":    {change: func(f *starterFixture) { f.s.StewardID = func() (string, error) { return "", boom } }, want: "stored identity"},
		"no identity reader": {change: func(f *starterFixture) { f.s.StewardID = nil }, want: "stored identity"},
		"no check":           {change: func(f *starterFixture) { f.s.Check = nil }, want: "no check"},
		"check":              {change: func(f *starterFixture) { f.s.Check = func() error { return boom } }, want: "boom"},
		"unavailable":        {change: func(f *starterFixture) { f.job.fail["available"] = boom }, want: "not supported"},
		"registration":       {change: func(f *starterFixture) { f.job.fail["unregister"] = boom }, want: "boom"},
		"program":            {change: func(f *starterFixture) { f.s.Exe += "-gone" }, want: "copy the steward program"},
		"register":           {change: func(f *starterFixture) { f.job.fail["register"] = boom }, want: "register the job"},
		"start":              {change: func(f *starterFixture) { f.job.fail["start"] = boom }, want: "start the job"},
		"no job": {change: func(f *starterFixture) {
			f.s.StartWait = 200 * time.Millisecond //timing:justified -- no job runs, so any bound ends the wait
		}, want: "did not start"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newStarter(t, smallProgram(t))
			if tc.change != nil {
				tc.change(f)
			}
			id := tc.id
			if id == "" {
				id = executionID
			}

			release, _, err := f.s.Start(context.Background(), id)

			require.ErrorContains(t, err, tc.want)
			assert.Nil(t, release)
			assert.NoDirExists(t, f.folder)
			assert.NoFileExists(t, f.job.registration())
			assert.Equal(t, name == "unavailable", errors.Is(err, commands.ErrRemovalUnsupported))
		})
	}
}

func TestWithdraw(t *testing.T) {
	f := newStarter(t, smallProgram(t))
	require.NoError(t, os.Mkdir(f.folder, 0o700))
	require.NoError(t, f.job.Register(context.Background()))
	unlock := holdLock(t, f.folder)

	require.ErrorIs(t, f.s.Withdraw(context.Background()), ErrRemovalRunning)
	assert.DirExists(t, f.folder)
	assert.FileExists(t, f.job.registration())

	unlock()
	require.NoError(t, f.s.Withdraw(context.Background()))
	assert.NoDirExists(t, f.folder)
	assert.NoFileExists(t, f.job.registration())

	// Nothing to remove on a host that cannot run the job.
	f.job.fail["available"] = errors.New("no service manager")
	f.job.fail["unregister"] = errors.New("no service manager")
	assert.NoError(t, f.s.Withdraw(context.Background()))
}

// The connected steward and the report-only link each have a handler, so two
// Starters of one process can be asked at the same time.
func TestStartsOfOneProcessDoNotOverlap(t *testing.T) {
	first := newStarter(t, smallProgram(t))
	second := *first.s
	other := &recordingJob{state: t.TempDir(), folder: first.folder, fail: map[string]error{}}
	second.Job = other
	entered, proceed := make(chan struct{}), make(chan struct{})
	first.job.start = func() error {
		close(entered)
		<-proceed
		holdLock(t, first.folder)
		return nil
	}
	results := make(chan error, 2)
	go func() {
		_, _, err := first.s.Start(context.Background(), executionID)
		results <- err
	}()
	<-entered

	short, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond) //timing:justified -- the first Start is blocked, so any bound ends the wait
	defer cancel()
	_, _, err := second.Start(short, "exec-2")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Empty(t, other.calls(t))

	go func() {
		_, _, err := second.Start(context.Background(), "exec-2")
		results <- err
	}()
	close(proceed)
	for range 2 {
		select {
		case err := <-results:
			require.NoError(t, err)
		case <-time.After(longWait):
			t.Fatal("a Start did not return")
		}
	}
	assert.Empty(t, other.calls(t), "the second request joined the running job")
}

func TestADiscardedStartLeavesNothing(t *testing.T) {
	f := newStarter(t, smallProgram(t))
	unlock := func() {}
	f.job.start = func() error {
		unlock = holdLock(t, f.folder)
		return nil
	}
	f.job.stopped = func() { unlock() }

	_, discard, err := f.s.Start(context.Background(), executionID)
	require.NoError(t, err)
	require.NoError(t, discard())

	assert.NoDirExists(t, f.folder)
	assert.NoFileExists(t, f.job.registration())
}

// A request that joined the job was not discarded, so the job is not either: not
// by the request that joined, and not by the one that started it.
func TestAJoinedJobIsNotDiscarded(t *testing.T) {
	f := newStarter(t, smallProgram(t))
	f.holdsLock(t)
	_, first, err := f.s.Start(context.Background(), executionID)
	require.NoError(t, err)
	_, second, err := f.s.Start(context.Background(), "exec-2")
	require.NoError(t, err)
	before := f.job.calls(t)

	require.ErrorIs(t, second(), stewardremoval.ErrStillRunning)
	require.ErrorIs(t, first(), stewardremoval.ErrStillRunning)

	assert.Equal(t, before, f.job.calls(t))
	assert.FileExists(t, filepath.Join(f.folder, markerName))
}
