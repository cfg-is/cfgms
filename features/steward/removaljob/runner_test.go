// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package removaljob

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/stewardremoval"
)

// run is a Runner over a prepared folder and a device.
type run struct {
	state, folder string
	job           *recordingJob
	runner        *Runner
}

// newRun prepares what a Starter leaves: the folder with the program, the
// marker, the release and the registration.
func newRun(t *testing.T) *run {
	t.Helper()
	r := &run{state: newDevice(t), folder: filepath.Join(privateDir(t), "removal")}
	require.NoError(t, createFolder(r.folder))
	require.NoError(t, copyProgram(smallProgram(t), r.folder))
	require.NoError(t, saveMarker(r.folder, testMarker()))
	require.NoError(t, os.WriteFile(filepath.Join(r.folder, goName), nil, 0o600))
	r.job = &recordingJob{state: r.state, folder: r.folder, fail: map[string]error{}}
	require.NoError(t, r.job.Register(context.Background()))
	r.runner = &Runner{
		Folder: r.folder, Job: r.job,
		Remove: deviceRemoval(r.state, modeRun), Report: fileReport(r.state), StewardID: sameSteward,
		RemoveIdentity: identityRemoval(r.state), ServiceInstalled: programInstalled(r.state),
		RetryFirst: time.Millisecond, RetryMax: 5 * time.Millisecond, RetryIdentityEvery: time.Millisecond,
	}
	return r
}

func (r *run) marker(t *testing.T) Marker {
	t.Helper()
	m, err := loadMarker(r.folder)
	require.NoError(t, err)
	return m
}

func (r *run) setMarker(t *testing.T, change func(*Marker)) {
	t.Helper()
	m := r.marker(t)
	change(&m)
	require.NoError(t, saveMarker(r.folder, m))
}

func (r *run) has(name string) bool { return exists(filepath.Join(r.state, name)) }

func (r *run) assertDone(t *testing.T) {
	t.Helper()
	assert.NoFileExists(t, r.job.registration())
	assertCleaned(t, r.folder)
}

// expectedNotes are the notes of a finished removal of the test device.
func expectedNotes() []string {
	notes := []string{"a note of the device"}
	if runtime.GOOS == "windows" {
		notes = append(notes, LeftProgramNote)
	}
	return notes
}

func TestRunRemovesAndReports(t *testing.T) {
	r := newRun(t)

	require.NoError(t, r.runner.Run(context.Background()))

	assert.False(t, r.has("program"))
	assert.False(t, r.has("identity"))
	assert.Equal(t, []stewardremoval.Report{{
		ExecutionID: executionID, Outcome: stewardremoval.OutcomeFinished, Left: expectedNotes(),
	}}, reports(t, r.state))
	r.assertDone(t)
}

func TestRunWithoutAValidMarkerRemovesNothing(t *testing.T) {
	// The document that the cases below spoil; it is accepted as it is.
	const valid = `{"version":1,"execution_id":"e","controller_url":"https://c","cert_store_dir":DIR,"steward_id":"s","accepted_at":"2026-01-01T00:00:00Z","state":"accepted"}`
	_, err := decodeMarker([]byte(strings.ReplaceAll(valid, "DIR", strconv.Quote(certStoreDir))))
	require.NoError(t, err)

	cases := map[string]func(t *testing.T, path string){
		"no folder": func(t *testing.T, path string) { require.NoError(t, os.RemoveAll(filepath.Dir(path))) },
		"no marker": func(t *testing.T, path string) { require.NoError(t, os.Remove(path)) },
	}
	for name, content := range map[string]string{
		"garbage":                   "{",
		"unknown field":             `{"version":1,"execution_id":"e","controller_url":"https://c","cert_store_dir":DIR,"steward_id":"s","accepted_at":"2026-01-01T00:00:00Z","state":"accepted","x":1}`,
		"two documents":             `{"version":1,"execution_id":"e","controller_url":"https://c","cert_store_dir":DIR,"steward_id":"s","accepted_at":"2026-01-01T00:00:00Z","state":"accepted"}{}`,
		"version":                   `{"version":2,"execution_id":"e","controller_url":"https://c","cert_store_dir":DIR,"steward_id":"s","accepted_at":"2026-01-01T00:00:00Z","state":"accepted"}`,
		"execution id":              `{"version":1,"execution_id":"a b","controller_url":"https://c","cert_store_dir":DIR,"steward_id":"s","accepted_at":"2026-01-01T00:00:00Z","state":"accepted"}`,
		"state":                     `{"version":1,"execution_id":"e","controller_url":"https://c","cert_store_dir":DIR,"steward_id":"s","accepted_at":"2026-01-01T00:00:00Z","state":"x"}`,
		"address":                   `{"version":1,"execution_id":"e","controller_url":"http://c","cert_store_dir":DIR,"steward_id":"s","accepted_at":"2026-01-01T00:00:00Z","state":"accepted"}`,
		"attempts":                  `{"version":1,"execution_id":"e","controller_url":"https://c","cert_store_dir":DIR,"steward_id":"s","accepted_at":"2026-01-01T00:00:00Z","state":"accepted","attempts":-1}`,
		"no folder of the identity": `{"version":1,"execution_id":"e","controller_url":"https://c","steward_id":"s","accepted_at":"2026-01-01T00:00:00Z","state":"accepted"}`,
		"relative identity folder":  `{"version":1,"execution_id":"e","controller_url":"https://c","cert_store_dir":"certs","steward_id":"s","accepted_at":"2026-01-01T00:00:00Z","state":"accepted"}`,
		"no steward id":             `{"version":1,"execution_id":"e","controller_url":"https://c","cert_store_dir":DIR,"accepted_at":"2026-01-01T00:00:00Z","state":"accepted"}`,
		"steward id with a newline": `{"version":1,"execution_id":"e","controller_url":"https://c","cert_store_dir":DIR,"steward_id":"a\nb","accepted_at":"2026-01-01T00:00:00Z","state":"accepted"}`,
		"relative installer CA":     `{"version":1,"execution_id":"e","controller_url":"https://c","cert_store_dir":DIR,"steward_id":"s","installer_ca":"ca.crt","accepted_at":"2026-01-01T00:00:00Z","state":"accepted"}`,
		"too large":                 strings.Repeat(" ", maxMarkerBytes+1),
	} {
		// A JSON string of the path is its Go quotation for the paths of a test host.
		content = strings.ReplaceAll(content, "DIR", strconv.Quote(certStoreDir))
		cases[name] = func(t *testing.T, path string) { require.NoError(t, os.WriteFile(path, []byte(content), 0o600)) }
	}
	for name, spoil := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRun(t)
			spoil(t, filepath.Join(r.folder, markerName))

			require.NoError(t, r.runner.Run(context.Background()))

			assert.True(t, r.has("program"))
			assert.True(t, r.has("identity"))
			assert.Empty(t, reports(t, r.state))
			r.assertDone(t)
		})
	}
}

func TestRunLeavesTheRemovalToTheJobThatHoldsTheLock(t *testing.T) {
	r := newRun(t)
	holdLock(t, r.folder)
	r.runner.LockWait = 200 * time.Millisecond //timing:justified -- the lock stays held, so any bound ends the wait

	require.NoError(t, r.runner.Run(context.Background()))

	assert.True(t, r.has("program"))
	assert.Zero(t, r.marker(t).Attempts)
	assert.FileExists(t, r.job.registration())

	// Also when the marker is gone: the folder is the other job's.
	require.NoError(t, os.Remove(filepath.Join(r.folder, markerName)))
	require.NoError(t, r.runner.Run(context.Background()))
	assert.FileExists(t, r.job.registration())
}

func TestRunGoesOnWithoutAReleaseAfterItsWait(t *testing.T) {
	r := newRun(t)
	require.NoError(t, os.Remove(filepath.Join(r.folder, goName)))
	r.runner.GoWait = 200 * time.Millisecond //timing:justified -- there is no release, so any bound ends the wait

	require.NoError(t, r.runner.Run(context.Background()))

	assert.False(t, r.has("identity"))
	r.assertDone(t)
}

func TestRunCancelledWhileItWaitsForTheReleaseRemovesNothing(t *testing.T) {
	r := newRun(t)
	require.NoError(t, os.Remove(filepath.Join(r.folder, goName)))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := r.runner.Run(ctx)

	require.ErrorIs(t, err, context.Canceled)
	assert.True(t, r.has("program"))
	assert.FileExists(t, r.job.registration())
	assert.Equal(t, StateAccepted, r.marker(t).State)
}

func TestShutdownDuringTheReportKeepsTheIdentity(t *testing.T) {
	for name, sendErr := range map[string]error{"not sent": errors.New("no connection"), "sent": nil} {
		t.Run(name, func(t *testing.T) {
			r := newRun(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.runner.Report = func(context.Context, Marker, stewardremoval.Report) error {
				cancel()
				return sendErr
			}

			err := r.runner.Run(ctx)

			require.ErrorIs(t, err, context.Canceled)
			assert.Equal(t, 1, ExitStatus(err))
			assert.True(t, r.has("identity"))
			assert.FileExists(t, r.job.registration())
			m := r.marker(t)
			assert.Equal(t, StateFinished, m.State)
			assert.Equal(t, sendErr == nil, m.Reported)

			// The job runs again at the next boot.
			r.runner.Report = fileReport(r.state)
			require.NoError(t, r.runner.Run(context.Background()))
			assert.False(t, r.has("identity"))
			if sendErr == nil {
				assert.Empty(t, reports(t, r.state), "no second report")
			} else {
				assert.Len(t, reports(t, r.state), 1)
			}
			r.assertDone(t)
		})
	}
}

func TestShutdownThatBreaksTheRemovalIsNoFailure(t *testing.T) {
	r := newRun(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.runner.Remove = func(_ func(), hook func([]string, error) error) ([]string, error) {
		cancel()
		broken := errors.New("the service manager is shutting down")
		return nil, hook(nil, broken)
	}

	err := r.runner.Run(ctx)

	require.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, reports(t, r.state))
	assert.Equal(t, StateAccepted, r.marker(t).State)
	assert.FileExists(t, r.job.registration())
}

func TestARefusedReportIsNotSentAgain(t *testing.T) {
	r := newRun(t)
	sends := 0
	r.runner.Report = func(context.Context, Marker, stewardremoval.Report) error {
		sends++
		return stewardremoval.ErrRefused
	}

	require.NoError(t, r.runner.Run(context.Background()))

	assert.Equal(t, 1, sends)
	assert.False(t, r.has("identity"))
	r.assertDone(t)
}

func TestAReportThatCannotBeSentDoesNotStopTheRemoval(t *testing.T) {
	r := newRun(t)
	sends := 0
	r.runner.Report = func(ctx context.Context, _ Marker, _ stewardremoval.Report) error {
		sends++
		_, bounded := ctx.Deadline()
		assert.True(t, bounded)
		return errors.New("no connection")
	}
	r.runner.FinishedFor = 100 * time.Millisecond //timing:justified -- no send succeeds, so any bound ends the retries

	require.NoError(t, r.runner.Run(context.Background()))

	assert.Greater(t, sends, 1)
	assert.False(t, r.has("identity"))
	r.assertDone(t)
}

func TestAFailedRemovalIsReportedAndCleanedUp(t *testing.T) {
	r := newRun(t)
	sends := 0
	var got stewardremoval.Report
	r.runner.Report = func(_ context.Context, m Marker, rep stewardremoval.Report) error {
		assert.Equal(t, controllerURL, m.ControllerURL)
		if sends++; sends < 3 {
			return errors.New("no connection")
		}
		got = rep
		return rep.Validate()
	}
	r.runner.Remove = func(_ func(), hook func([]string, error) error) ([]string, error) {
		notes := []string{"kept\na file", strings.Repeat("x", 2*stewardremoval.MaxLeftBytes)}
		for range 2 * stewardremoval.MaxLeftNotes {
			notes = append(notes, "more")
		}
		failed := errors.New("left on the device:\n" + strings.Repeat("y", 2*stewardremoval.MaxReasonBytes))
		_ = hook(notes, failed)
		return notes, failed
	}

	require.NoError(t, r.runner.Run(context.Background()))

	assert.Equal(t, 3, sends)
	assert.Equal(t, stewardremoval.OutcomeFailed, got.Outcome)
	assert.True(t, strings.HasPrefix(got.Reason, "left on the device: y"))
	assert.Len(t, got.Left, stewardremoval.MaxLeftNotes)
	assert.Equal(t, "kept a file", got.Left[0])
	assert.True(t, r.has("identity"))
	r.assertDone(t)
}

func TestAnInterruptedFailureReportIsSentLaterWithoutRemovingAgain(t *testing.T) {
	r := newRun(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	removals := 0
	r.runner.Remove = func(_ func(), hook func([]string, error) error) ([]string, error) {
		removals++
		return []string{"a note"}, errors.New("a service stays")
	}
	r.runner.Report = func(context.Context, Marker, stewardremoval.Report) error {
		cancel()
		return errors.New("no connection")
	}

	require.ErrorIs(t, r.runner.Run(ctx), context.Canceled)
	assert.Equal(t, StateFailed, r.marker(t).State)
	assert.FileExists(t, r.job.registration())

	r.runner.Report = fileReport(r.state)
	require.NoError(t, r.runner.Run(context.Background()))

	assert.Equal(t, 1, removals)
	assert.Equal(t, []stewardremoval.Report{{
		ExecutionID: executionID, Outcome: stewardremoval.OutcomeFailed,
		Reason: "a service stays", Left: []string{"a note"},
	}}, reports(t, r.state))
	r.assertDone(t)
}

func TestAnIdentityThatStaysIsTriedAgainAtTheNextBoot(t *testing.T) {
	r := newRun(t)
	// A folder with a file in it cannot be removed as a file.
	identity := filepath.Join(r.state, "identity")
	require.NoError(t, os.Remove(identity))
	require.NoError(t, os.MkdirAll(filepath.Join(identity, "held"), 0o700))

	err := r.runner.Run(context.Background())

	require.ErrorIs(t, err, ErrNoRestart)
	assert.FileExists(t, r.job.registration())
	assert.Equal(t, StateFinished, r.marker(t).State)

	require.NoError(t, os.RemoveAll(identity))
	require.NoError(t, r.runner.Run(context.Background()))
	assert.Len(t, reports(t, r.state), 1)
	r.assertDone(t)
}

func TestARemovalInterruptedTooOftenFails(t *testing.T) {
	r := newRun(t)
	r.setMarker(t, func(m *Marker) { m.Attempts = maxAttempts })

	require.NoError(t, r.runner.Run(context.Background()))

	assert.True(t, r.has("program"), "nothing more is removed")
	assert.Equal(t, []stewardremoval.Report{{
		ExecutionID: executionID, Outcome: stewardremoval.OutcomeFailed,
		Reason: "the removal was interrupted 10 times",
	}}, reports(t, r.state))
	r.assertDone(t)
}

func TestTheTenthAttemptStillRemoves(t *testing.T) {
	r := newRun(t)
	r.setMarker(t, func(m *Marker) { m.Attempts = maxAttempts - 1 })

	require.NoError(t, r.runner.Run(context.Background()))

	assert.False(t, r.has("identity"))
}

func TestAFinishedRemovalInterruptedTooOftenOnlyCleansUp(t *testing.T) {
	r := newRun(t)
	require.NoError(t, remove(filepath.Join(r.state, "program")))
	r.setMarker(t, func(m *Marker) { m.Attempts, m.State = maxAttempts, StateFinished })

	require.NoError(t, r.runner.Run(context.Background()))

	assert.True(t, r.has("identity"))
	assert.Empty(t, reports(t, r.state))
	r.assertDone(t)
}

func TestTheFolderStaysWhileTheRegistrationDoes(t *testing.T) {
	r := newRun(t)
	r.job.fail["unregister"] = errors.New("boom")

	err := r.runner.Run(context.Background())

	require.ErrorContains(t, err, "remove the registration")
	assert.Equal(t, 0, exitStatus("darwin", err), "launchd would start the job again without end")
	assert.Equal(t, 1, exitStatus("linux", err))
	assert.DirExists(t, r.folder)
	assert.FileExists(t, filepath.Join(r.folder, markerName))
}

func TestAProgramThatCannotBeDeletedGoesAtTheNextRestart(t *testing.T) {
	r := newRun(t)
	var scheduled []string
	r.runner.DeleteAtRestart = func(path string) error {
		scheduled = append(scheduled, path)
		return nil
	}

	require.NoError(t, r.runner.Run(context.Background()))

	assert.Equal(t, []string{CopyPath(r.folder), filepath.Join(r.folder, lockName), r.folder}, scheduled)
	assert.NoFileExists(t, filepath.Join(r.folder, markerName))
	assert.NoFileExists(t, filepath.Join(r.folder, goName))
	assert.Equal(t, []string{"a note of the device", LeftProgramNote}, reports(t, r.state)[0].Left)
}

func TestAfterAFailureTheLockedProgramStays(t *testing.T) {
	r := newRun(t)
	r.runner.DeleteAtRestart = func(path string) error {
		t.Errorf("scheduled %s", path)
		return nil
	}
	r.runner.Remove = func(func(), func([]string, error) error) ([]string, error) { return nil, errors.New("boom") }

	require.NoError(t, r.runner.Run(context.Background()))

	assert.FileExists(t, CopyPath(r.folder))
	assert.NoFileExists(t, filepath.Join(r.folder, markerName))
}

// orderJob records what is in the folder when the registration is removed.
type orderJob struct {
	*recordingJob
	scheduled *[]string
	failures  int
	seen      []string
}

func (j *orderJob) Unregister(ctx context.Context) error {
	j.seen = append(j.seen, fmt.Sprintf("marker=%t scheduled=%d",
		exists(filepath.Join(j.folder, markerName)), len(*j.scheduled)))
	if len(j.seen) <= j.failures {
		return errors.New("boom")
	}
	return j.recordingJob.Unregister(ctx)
}

func TestTheLockedCleanUpUnregistersLast(t *testing.T) {
	for name, tc := range map[string]struct {
		fail      bool
		failures  int
		tries     int
		scheduled int
		wantErr   bool
	}{
		"finished":          {tries: 1, scheduled: 3},
		"failed":            {fail: true, tries: 1},
		"a second try":      {failures: 1, tries: 2, scheduled: 3},
		"every try failing": {failures: unregisterTries, tries: unregisterTries, scheduled: 3, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRun(t)
			var scheduled []string
			job := &orderJob{recordingJob: r.job, scheduled: &scheduled, failures: tc.failures}
			r.runner.Job = job
			r.runner.RetryFirst = time.Millisecond
			r.runner.DeleteAtRestart = func(path string) error {
				scheduled = append(scheduled, path)
				return nil
			}
			if tc.fail {
				r.runner.Remove = func(func(), func([]string, error) error) ([]string, error) { return nil, errors.New("boom") }
			}

			err := r.runner.Run(context.Background())

			assert.Equal(t, tc.wantErr, err != nil, "%v", err)
			require.Len(t, job.seen, tc.tries)
			assert.Equal(t, fmt.Sprintf("marker=false scheduled=%d", tc.scheduled), job.seen[0])
		})
	}
}

func TestTheNotesLeaveRoomForTheProgramNote(t *testing.T) {
	r := &Runner{DeleteAtRestart: func(string) error { return nil }}
	left := make([]string, 2*stewardremoval.MaxLeftNotes)

	rep := r.finishedReport(testMarker(), left)

	require.NoError(t, rep.Validate())
	require.Len(t, rep.Left, stewardremoval.MaxLeftNotes)
	assert.Equal(t, LeftProgramNote, rep.Left[len(rep.Left)-1])
}

// splitJob records, at each part of an unregistration that ends the job, whether
// the folder is still there.
type splitJob struct {
	*recordingJob
	steps []string
}

func (j *splitJob) step(name string) {
	if exists(j.folder) {
		name += " with folder"
	}
	j.steps = append(j.steps, name)
}

func (j *splitJob) RemoveRegistrationFiles() error {
	j.step("remove files")
	return remove(j.registration())
}

func (j *splitJob) Bootout(context.Context) error {
	j.step("bootout")
	return nil
}

func TestAJobThatUnregisteringEndsIsBootedOutLast(t *testing.T) {
	r := newRun(t)
	job := &splitJob{recordingJob: r.job}
	r.runner.Job = job

	require.NoError(t, r.runner.Run(context.Background()))

	want := []string{"remove files with folder", "bootout"}
	if runtime.GOOS == "windows" {
		want[1] += " with folder"
	}
	assert.Equal(t, want, job.steps)
}

func TestAnIncompleteRunnerDoesNothing(t *testing.T) {
	require.ErrorIs(t, (&Runner{}).Run(context.Background()), ErrNoRestart)
}

// A marker that cannot be read says nothing about the removal: the job keeps
// everything and runs again.
func TestAMarkerThatCannotBeReadKeepsTheJob(t *testing.T) {
	r := newRun(t)
	path := filepath.Join(r.folder, markerName)
	require.NoError(t, os.Remove(path))
	// A folder opens, and then does not read.
	require.NoError(t, os.Mkdir(path, 0o700))

	err := r.runner.Run(context.Background())

	require.Error(t, err)
	assert.True(t, IsRunError(err))
	assert.Equal(t, 1, ExitStatusOn("linux", err))
	assert.Equal(t, 0, ExitStatusOn("darwin", err), "launchd would start the job again without end")
	assert.True(t, r.has("identity"))
	assert.FileExists(t, r.job.registration())
	assert.DirExists(t, r.folder)
}

func TestRunWaitsForTheRelease(t *testing.T) {
	r := newRun(t)
	require.NoError(t, os.Remove(filepath.Join(r.folder, goName)))
	r.runner.GoWait = longWait
	done := make(chan error, 1)
	go func() { done <- r.runner.Run(context.Background()) }()

	// The job has counted its attempt, so it is at its wait.
	require.Eventually(t, func() bool {
		m, err := loadMarker(r.folder)
		return err == nil && m.Attempts == 1
	}, longWait, pollEvery)
	select {
	case err := <-done:
		t.Fatalf("the job did not wait: %v", err)
	case <-time.After(5 * pollEvery):
	}
	assert.True(t, r.has("program"))
	require.NoError(t, os.WriteFile(filepath.Join(r.folder, goName), nil, 0o600))

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(longWait):
		t.Fatal("the job did not go on after the release")
	}
	assert.False(t, r.has("program"))
}

// Another steward ID in the identity folder means that the device was enrolled
// again: the job is one of an earlier installation.
func TestAJobOfAnEarlierEnrolmentRemovesNothing(t *testing.T) {
	for _, state := range []string{StateAccepted, StateFinished, StateFailed} {
		t.Run(state, func(t *testing.T) {
			r := newRun(t)
			log := logging.NewCapturingLogger()
			r.runner.Log = log
			r.runner.StewardID = func(dir string) (string, error) {
				assert.Equal(t, certStoreDir, dir)
				return "steward-new", nil
			}
			r.setMarker(t, func(m *Marker) { m.State = state })

			require.NoError(t, r.runner.Run(context.Background()))

			assert.True(t, r.has("program"))
			assert.True(t, r.has("identity"))
			assert.Empty(t, reports(t, r.state), "nothing is signed with the new identity")
			assert.NotZero(t, log.WarnCount())
			r.assertDone(t)
		})
	}
}

func TestAnEnrolmentDuringTheRemovalKeepsTheNewIdentity(t *testing.T) {
	for name, tc := range map[string]struct {
		newFrom int // the call of StewardID from which the identity is the new one
		reports int
	}{
		"before the report":         {newFrom: 2},
		"before the identity stage": {newFrom: 3, reports: 1},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRun(t)
			calls := 0
			r.runner.StewardID = func(string) (string, error) {
				if calls++; calls >= tc.newFrom {
					return "steward-new", nil
				}
				return stewardID, nil
			}

			require.NoError(t, r.runner.Run(context.Background()))

			assert.False(t, r.has("program"))
			assert.True(t, r.has("identity"))
			assert.Len(t, reports(t, r.state), tc.reports)
			r.assertDone(t)
		})
	}
}

func TestAnIdentityThatCannotBeReadDoesNotStopTheRemoval(t *testing.T) {
	for name, err := range map[string]error{"missing": nil, "unreadable": errors.New("boom")} {
		t.Run(name, func(t *testing.T) {
			r := newRun(t)
			r.runner.StewardID = func(string) (string, error) { return "", err }

			require.NoError(t, r.runner.Run(context.Background()))

			assert.False(t, r.has("identity"))
			r.assertDone(t)
		})
	}
}

// resumedFinished is a job that runs again after its removal was finished but
// for the identity. The whole removal must not run again.
func resumedFinished(t *testing.T) *run {
	t.Helper()
	r := newRun(t)
	require.NoError(t, remove(filepath.Join(r.state, "program")))
	r.setMarker(t, func(m *Marker) { m.State, m.Attempts, m.Left = StateFinished, 1, []string{"kept from before"} })
	r.runner.Remove = func(func(), func([]string, error) error) ([]string, error) {
		t.Error("the whole removal ran again")
		return nil, nil
	}
	return r
}

func TestAResumedFinishedRemovalRemovesOnlyTheIdentity(t *testing.T) {
	r := resumedFinished(t)

	require.NoError(t, r.runner.Run(context.Background()))

	assert.False(t, r.has("identity"))
	all := reports(t, r.state)
	require.Len(t, all, 1)
	assert.Equal(t, stewardremoval.OutcomeFinished, all[0].Outcome)
	assert.Equal(t, "kept from before", all[0].Left[0])
	r.assertDone(t)
}

func TestAResumedFinishedRemovalLeavesANewInstallationAlone(t *testing.T) {
	r := resumedFinished(t)
	require.NoError(t, os.WriteFile(filepath.Join(r.state, "program"), nil, 0o600))
	r.setMarker(t, func(m *Marker) { m.Reported = true })

	require.NoError(t, r.runner.Run(context.Background()))

	assert.True(t, r.has("program"))
	assert.True(t, r.has("identity"))
	assert.Empty(t, reports(t, r.state))
	r.assertDone(t)
}

func TestAResumedFinishedRemovalThatCannotSeeTheServiceRemovesNothing(t *testing.T) {
	r := resumedFinished(t)
	r.runner.ServiceInstalled = func() (bool, error) { return false, errors.New("boom") }

	err := r.runner.Run(context.Background())

	require.ErrorIs(t, err, ErrNoRestart)
	assert.True(t, r.has("identity"))
	assert.FileExists(t, r.job.registration())
}

func TestTheIdentityStageIsTriedAgainInTheSameRun(t *testing.T) {
	for name, tc := range map[string]struct {
		failures, tries int
		fails           bool
	}{
		"the last try succeeds": {failures: identityTries - 1, tries: identityTries},
		"every try fails":       {failures: identityTries, tries: identityTries, fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			r := resumedFinished(t)
			r.runner.RetryIdentityEvery = time.Millisecond
			tries := 0
			r.runner.RemoveIdentity = func() error {
				if tries++; tries <= tc.failures {
					return errors.New("in use")
				}
				return identityRemoval(r.state)()
			}

			err := r.runner.Run(context.Background())

			assert.Equal(t, tc.tries, tries)
			assert.Equal(t, tc.fails, errors.Is(err, ErrNoRestart), "%v", err)
			assert.Equal(t, tc.fails, r.has("identity"))
			assert.Len(t, reports(t, r.state), 1)
		})
	}
}

func TestTheFinishedReportIsSentOnlyInOneTryOfARun(t *testing.T) {
	r := newRun(t)
	r.runner.FinishedFor = 100 * time.Millisecond //timing:justified -- no send succeeds, so any bound ends the retries
	r.runner.RetryIdentityEvery = time.Millisecond
	sends, sendsOfTheFirstTry, tries := 0, 0, 0
	r.runner.Report = func(context.Context, Marker, stewardremoval.Report) error {
		sends++
		return errors.New("no connection")
	}
	r.runner.Remove = func(_ func(), hook func([]string, error) error) ([]string, error) {
		require.NoError(t, remove(filepath.Join(r.state, "program")))
		require.NoError(t, hook(nil, nil))
		sendsOfTheFirstTry, tries = sends, tries+1
		return nil, errors.New("in use")
	}
	r.runner.RemoveIdentity = func() error {
		if tries++; tries < identityTries {
			return errors.New("in use")
		}
		return identityRemoval(r.state)()
	}

	require.NoError(t, r.runner.Run(context.Background()))

	assert.Equal(t, identityTries, tries)
	assert.Equal(t, sendsOfTheFirstTry, sends)
	r.assertDone(t)
}

// The first try of a run that removes everything is that removal's own.
func TestTheIdentityStageOfAFirstRunIsTriedAgain(t *testing.T) {
	r := newRun(t)
	r.runner.RetryIdentityEvery = time.Millisecond
	r.runner.Remove = func(_ func(), hook func([]string, error) error) ([]string, error) {
		require.NoError(t, remove(filepath.Join(r.state, "program")))
		require.NoError(t, hook(nil, nil))
		return nil, errors.New("in use")
	}

	require.NoError(t, r.runner.Run(context.Background()))

	assert.False(t, r.has("identity"))
	r.assertDone(t)
}

func TestAtTheRunLimitAnIdentityThatStaysIsNamedInTheLog(t *testing.T) {
	r := resumedFinished(t)
	log := logging.NewCapturingLogger()
	r.runner.Log = log
	r.setMarker(t, func(m *Marker) { m.Attempts = maxAttempts })

	require.NoError(t, r.runner.Run(context.Background()))

	entry, ok := log.FindError("removaljob: the identity was not removed; remove this folder by hand")
	require.True(t, ok)
	assert.Equal(t, logging.SanitizeLogValue(certStoreDir), entry["folder"])
	r.assertDone(t)
}

// goneThenBroken removes the service, as the program of the device stands for
// it, and then fails for as long as broken says so.
func goneThenBroken(r *run, tries *int, broken func() bool) func(func(), func([]string, error) error) ([]string, error) {
	whole := deviceRemoval(r.state, modeRun)
	return func(uninstalled func(), hook func([]string, error) error) ([]string, error) {
		*tries++
		if !broken() {
			return whole(uninstalled, hook)
		}
		if err := remove(filepath.Join(r.state, "program")); err != nil {
			return nil, err
		}
		failed := errors.New("a file stays")
		_ = hook([]string{"a note"}, failed)
		return []string{"a note"}, failed
	}
}

func TestAFailureAfterTheServiceIsRemovedIsNotTheEnd(t *testing.T) {
	r := newRun(t)
	tries, broken := 0, true
	r.runner.Remove = goneThenBroken(r, &tries, func() bool { return broken })
	r.runner.RetryRemovalEvery = time.Millisecond

	err := r.runner.Run(context.Background())

	require.ErrorIs(t, err, ErrNoRestart)
	assert.Equal(t, removalTries, tries)
	want := []stewardremoval.Report{{
		ExecutionID: executionID, Outcome: stewardremoval.OutcomeFailed,
		Reason: "a file stays; " + tryAgainNote, Left: []string{"a note"},
	}}
	assert.Equal(t, want, reports(t, r.state))
	assert.FileExists(t, r.job.registration())
	assert.Equal(t, StateAccepted, r.marker(t).State)

	// The next boot fails too: nothing is reported again.
	require.ErrorIs(t, r.runner.Run(context.Background()), ErrNoRestart)
	assert.Equal(t, 2*removalTries, tries)
	assert.Equal(t, want, reports(t, r.state))

	// A later one succeeds and says so.
	broken = false
	require.NoError(t, r.runner.Run(context.Background()))
	all := reports(t, r.state)
	require.Len(t, all, 2)
	assert.Equal(t, stewardremoval.OutcomeFinished, all[1].Outcome)
	assert.Equal(t, executionID, all[1].ExecutionID)
	assert.False(t, r.has("identity"))
	r.assertDone(t)
}

func TestASecondTryInTheSameRunCanSucceed(t *testing.T) {
	r := newRun(t)
	tries := 0
	r.runner.Remove = goneThenBroken(r, &tries, func() bool { return tries == 1 })
	r.runner.RetryRemovalEvery = time.Millisecond

	require.NoError(t, r.runner.Run(context.Background()))

	assert.Equal(t, 2, tries)
	all := reports(t, r.state)
	require.Len(t, all, 1)
	assert.Equal(t, stewardremoval.OutcomeFinished, all[0].Outcome)
	r.assertDone(t)
}

// A marker that cannot be written, as on a full disk, keeps the identity; the
// service is gone by then, so it is tried again.
func TestAMarkerThatCannotBeWrittenAfterTheServiceIsRemoved(t *testing.T) {
	r := newRun(t)
	path := filepath.Join(r.folder, markerName)
	whole := deviceRemoval(r.state, modeRun)
	var content []byte
	tries := 0
	r.runner.Remove = func(uninstalled func(), hook func([]string, error) error) ([]string, error) {
		if tries++; tries == 1 {
			var err error
			content, err = os.ReadFile(path)
			require.NoError(t, err)
			require.NoError(t, os.Remove(path))
			require.NoError(t, os.Mkdir(path, 0o700))
		} else if tries == 2 {
			assert.True(t, r.has("identity"))
			require.NoError(t, os.Remove(path))
			require.NoError(t, os.WriteFile(path, content, 0o600))
		}
		return whole(uninstalled, hook)
	}
	r.runner.RetryRemovalEvery = time.Millisecond

	require.NoError(t, r.runner.Run(context.Background()))

	assert.Equal(t, 2, tries)
	assert.False(t, r.has("identity"))
	r.assertDone(t)
}

func TestADeferredRemovalAtTheRunLimitCleansUp(t *testing.T) {
	r := newRun(t)
	require.NoError(t, remove(filepath.Join(r.state, "program")))
	r.setMarker(t, func(m *Marker) { m.Attempts, m.ServiceRemoved, m.RetryReported = maxAttempts, true, true })
	log := logging.NewCapturingLogger()
	r.runner.Log = log

	require.NoError(t, r.runner.Run(context.Background()))

	assert.True(t, r.has("identity"))
	assert.Empty(t, reports(t, r.state))
	assert.NotZero(t, log.ErrorCount())
	r.assertDone(t)
}

func TestADeferredRemovalLeavesANewInstallationAlone(t *testing.T) {
	r := newRun(t)
	r.setMarker(t, func(m *Marker) { m.ServiceRemoved, m.RetryReported = true, true })

	require.NoError(t, r.runner.Run(context.Background()))

	assert.True(t, r.has("program"))
	assert.True(t, r.has("identity"))
	assert.Empty(t, reports(t, r.state))
	r.assertDone(t)
}

func TestAnUndeliveredDeferredRemovalLeavesANewInstallationAlone(t *testing.T) {
	r := newRun(t)
	tries := 0
	r.runner.Remove = goneThenBroken(r, &tries, func() bool { return true })
	r.runner.RetryRemovalEvery = time.Millisecond
	r.runner.Report = func(context.Context, Marker, stewardremoval.Report) error { return stewardremoval.ErrRefused }
	require.ErrorIs(t, r.runner.Run(context.Background()), ErrNoRestart)
	require.False(t, r.marker(t).RetryReported)
	assert.True(t, r.marker(t).ServiceRemoved)
	require.NoError(t, os.WriteFile(filepath.Join(r.state, "program"), nil, 0o600))

	require.NoError(t, r.runner.Run(context.Background()))

	assert.Equal(t, removalTries, tries)
	assert.True(t, r.has("program"))
	assert.True(t, r.has("identity"))
	r.assertDone(t)
}

func TestAnInstallationBetweenTwoTriesIsLeftAlone(t *testing.T) {
	r := newRun(t)
	tries, looks := 0, 0
	r.runner.Remove = goneThenBroken(r, &tries, func() bool { return true })
	r.runner.RetryRemovalEvery = time.Millisecond
	r.runner.ServiceInstalled = func() (bool, error) {
		looks++
		return looks > 1, nil
	}

	require.NoError(t, r.runner.Run(context.Background()))

	assert.Equal(t, 1, tries)
	assert.True(t, r.has("identity"))
	r.assertDone(t)
}

// Windows lists a deleted service while somebody holds a handle of it.
func TestAnUninstalledServiceThatIsStillListedIsNotTheEnd(t *testing.T) {
	r := newRun(t)
	tries := 0
	r.runner.RetryRemovalEvery = time.Millisecond
	r.runner.ServiceInstalled = func() (bool, error) { return true, nil }
	r.runner.Remove = func(uninstalled func(), _ func([]string, error) error) ([]string, error) {
		tries++
		uninstalled()
		assert.True(t, r.marker(t).ServiceRemoved, "saved at once")
		return nil, errors.New("a file stays")
	}

	require.ErrorIs(t, r.runner.Run(context.Background()), ErrNoRestart)

	assert.Equal(t, removalTries, tries)
	assert.FileExists(t, r.job.registration())
	require.Len(t, reports(t, r.state), 1)
	assert.Contains(t, reports(t, r.state)[0].Reason, tryAgainNote)
}

func TestAServiceStateThatCannotBeReadDefersAFailure(t *testing.T) {
	r := newRun(t)
	tries := 0
	r.runner.RetryRemovalEvery = time.Millisecond
	r.runner.ServiceInstalled = func() (bool, error) { return false, errors.New("boom") }
	r.runner.Remove = func(func(), func([]string, error) error) ([]string, error) {
		tries++
		return nil, errors.New("a file stays")
	}

	require.ErrorIs(t, r.runner.Run(context.Background()), ErrNoRestart)

	assert.Equal(t, removalTries, tries)
	assert.FileExists(t, r.job.registration())
	assert.Equal(t, StateAccepted, r.marker(t).State)

	// After the service was removed, nothing is run without that state.
	r.setMarker(t, func(m *Marker) { m.ServiceRemoved = true })
	require.ErrorIs(t, r.runner.Run(context.Background()), ErrNoRestart)
	assert.Equal(t, removalTries, tries)
	assert.FileExists(t, r.job.registration())
}

func TestAShutdownBetweenTwoTriesKeepsTheJob(t *testing.T) {
	r := newRun(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tries := 0
	r.runner.Remove = goneThenBroken(r, &tries, func() bool { return true })
	r.runner.RetryRemovalEvery = longWait
	r.runner.ServiceInstalled = func() (bool, error) {
		cancel()
		return false, nil
	}

	require.ErrorIs(t, r.runner.Run(ctx), context.Canceled)

	assert.Equal(t, 1, tries)
	assert.Empty(t, reports(t, r.state))
	assert.FileExists(t, r.job.registration())
}

// A rollout or a proxy can refuse for a while: the report is sent again, but not
// for as long as one that the network loses.
func TestADeniedReportIsSentAgainForALimitedTime(t *testing.T) {
	t.Run("taken later", func(t *testing.T) {
		r := newRun(t)
		sends := 0
		r.runner.Report = func(context.Context, Marker, stewardremoval.Report) error {
			if sends++; sends < 3 {
				return stewardremoval.ErrDenied
			}
			return nil
		}
		r.runner.DeniedFor = longWait

		require.NoError(t, r.runner.Run(context.Background()))

		assert.Equal(t, 3, sends)
		r.assertDone(t)
	})
	t.Run("denied for good", func(t *testing.T) {
		r := newRun(t)
		sends := 0
		r.runner.Report = func(context.Context, Marker, stewardremoval.Report) error {
			sends++
			return stewardremoval.ErrDenied
		}
		// FinishedFor stays at its hour.
		r.runner.DeniedFor = 100 * time.Millisecond //timing:justified -- every send is denied, so any bound ends the retries
		started := time.Now()

		require.NoError(t, r.runner.Run(context.Background()))

		assert.Greater(t, sends, 1)
		assert.Less(t, time.Since(started), longWait)
		assert.False(t, r.has("identity"))
		r.assertDone(t)
	})
}

// A discarded removal takes the marker away from a job that still waits.
func TestAJobWhoseRemovalIsDiscardedRemovesNothing(t *testing.T) {
	r := newRun(t)
	require.NoError(t, os.Remove(filepath.Join(r.folder, goName)))
	r.runner.GoWait = 5 * longWait
	done := make(chan error, 1)
	go func() { done <- r.runner.Run(context.Background()) }()
	require.Eventually(t, func() bool {
		m, err := loadMarker(r.folder)
		return err == nil && m.Attempts == 1
	}, longWait, pollEvery)

	require.NoError(t, os.Remove(filepath.Join(r.folder, markerName)))

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(longWait):
		t.Fatal("the job did not end")
	}
	assert.True(t, r.has("program"))
	assert.True(t, r.has("identity"))
}
