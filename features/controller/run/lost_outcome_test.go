// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
)

var errStoreDown = errors.New("store unavailable")

// flakyRunStore is the real run store with single writes failing while the test
// says so, as during a short database outage.
type flakyRunStore struct {
	RunStore
	failFinishRun, failJobResult, failGetRun bool
}

func (s *flakyRunStore) GetRun(runID string) (*RunRecord, error) {
	if s.failGetRun {
		return nil, errStoreDown
	}
	return s.RunStore.GetRun(runID)
}

func (s *flakyRunStore) FinishRun(runID string, status RunStatus) error {
	if s.failFinishRun {
		return errStoreDown
	}
	return s.RunStore.FinishRun(runID, status)
}

func (s *flakyRunStore) UpdateJobResult(jobID string, status JobStatus, executionID, output, stderr string, exitCode int) (bool, error) {
	if s.failJobResult {
		return false, errStoreDown
	}
	return s.RunStore.UpdateJobResult(jobID, status, executionID, output, stderr, exitCode)
}

// flakyQueueStore is the real queue store whose reads can fail.
type flakyQueueStore struct {
	scriptmodule.QueueStore
	failList, failGet bool
}

func (s *flakyQueueStore) Get(executionID string) (*scriptmodule.QueueEntry, error) {
	if s.failGet {
		return nil, errStoreDown
	}
	return s.QueueStore.Get(executionID)
}

func (s *flakyQueueStore) List(deviceID string) ([]*scriptmodule.QueueEntry, error) {
	if s.failList {
		return nil, errStoreDown
	}
	return s.QueueStore.List(deviceID)
}

// lostOutcomeFixture is an expiry fixture over flaky stores. Its queue maxAge is
// long, so no entry expires by itself; sweepAt runs the sweep in the future.
type lostOutcomeFixture struct {
	*expiryFixture
	runs  *flakyRunStore
	lists *flakyQueueStore
	start time.Time
}

func newLostOutcomeFixture(t *testing.T) *lostOutcomeFixture {
	t.Helper()
	runs := &flakyRunStore{RunStore: singleConnRunStore(t)}
	lists := &flakyQueueStore{QueueStore: scriptmodule.NewInMemoryQueueStore()}
	queue := scriptmodule.NewExecutionQueue(scriptmodule.NewExecutionMonitor(), time.Hour, lists, nil, 0)
	t.Cleanup(queue.Stop)
	return &lostOutcomeFixture{
		expiryFixture: &expiryFixture{queueStore: lists, queue: queue, manager: NewManager(runs, queue), maxAge: time.Hour},
		runs:          runs, lists: lists, start: time.Now().UTC().Add(2 * time.Hour),
	}
}

func (f *lostOutcomeFixture) sweepAt(t *testing.T, after time.Duration) []scriptmodule.ExpiredActionJob {
	t.Helper()
	closed, err := f.manager.ExpireScriptJobs(context.Background(), f.start.Add(after))
	require.NoError(t, err)
	return closed
}

func (f *lostOutcomeFixture) assertRun(t *testing.T, runID string, want RunStatus) {
	t.Helper()
	r, err := f.manager.GetRun(context.Background(), runID)
	require.NoError(t, err)
	assert.Equal(t, want, r.Status)
}

// endEntry ends the job's queue entry as the dispatcher does before it records the
// outcome.
func (f *lostOutcomeFixture) endEntry(t *testing.T, job *JobRecord, state scriptmodule.QueueState) {
	t.Helper()
	if state == scriptmodule.QueueStateCancelled {
		require.NoError(t, f.queue.CancelExecution(job.DeviceID, job.ExecutionID))
		return
	}
	_, err := f.queue.DequeueForDevice(job.DeviceID)
	require.NoError(t, err)
	require.NoError(t, f.queue.AcknowledgeCompletion(job.ExecutionID, job.DeviceID, state, nil))
}

func TestFinishRuns_LaterSweepFinishesAFailedRecompute(t *testing.T) {
	f := newExpiryFixture(t)
	runs := &flakyRunStore{RunStore: f.store}
	f.manager = NewManager(runs, f.queue)
	runID, _ := f.command(t, "dev-recompute")
	f.expireEntries(t)
	ctx, at := context.Background(), time.Now().UTC().Add(time.Second)

	runs.failFinishRun = true
	closed, err := f.manager.ExpireScriptJobs(ctx, at)
	require.ErrorIs(t, err, errStoreDown)
	require.Len(t, closed, 1, "the job is closed although its run was not advanced")
	require.ErrorIs(t, f.manager.FinishRuns(ctx, at), errStoreDown)
	r, err := f.manager.GetRun(ctx, runID)
	require.NoError(t, err)
	require.Equal(t, RunStatusRunning, r.Status)

	runs.failFinishRun = false
	assert.Empty(t, f.sweep(t), "no later sweep lists the job")
	require.NoError(t, f.manager.FinishRuns(ctx, at))
	r, err = f.manager.GetRun(ctx, runID)
	require.NoError(t, err)
	assert.Equal(t, RunStatusFailed, r.Status)
	assert.Equal(t, 1, r.FailedJobs)
}

func TestFinishRuns_LeavesARunWithAnOpenJob(t *testing.T) {
	f := newLostOutcomeFixture(t)
	runID := startCommand(t, f.manager, f.queue, "echo hi", scriptmodule.ShellBash, "dev-a", "dev-b")
	jobs, err := f.manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	require.NoError(t, f.manager.RecordJobResult(context.Background(), runID, jobs[0].JobID, jobs[0].ExecutionID, false, "", "", 0))

	require.NoError(t, f.manager.FinishRuns(context.Background(), f.start))
	f.assertRun(t, runID, RunStatusRunning)
}

// A start that stopped after it ended its only job as a duplicate leaves a pending
// run; a run that is still being started is left alone.
func TestFinishRuns_FinishesAnOldPendingRun(t *testing.T) {
	f := newLostOutcomeFixture(t)
	now := time.Now().UTC()
	require.NoError(t, f.runs.CreateRun(&RunRecord{RunID: "run-stopped", TenantID: "t", CreatedAt: now, Status: RunStatusPending, JobCount: 1}))
	require.NoError(t, f.runs.CreateJob(&JobRecord{JobID: "job-stopped", RunID: "run-stopped", DeviceID: "dev", Status: JobStatusCancelled, CreatedAt: now}))

	require.NoError(t, f.manager.FinishRuns(context.Background(), now.Add(unfinishedPendingAge)))
	f.assertRun(t, "run-stopped", RunStatusPending)
	require.NoError(t, f.manager.FinishRuns(context.Background(), now.Add(unfinishedPendingAge+time.Second)))
	f.assertRun(t, "run-stopped", RunStatusCancelled)

	require.NoError(t, f.runs.CreateRun(&RunRecord{RunID: "run-no-job", TenantID: "t", CreatedAt: now, Status: RunStatusPending, JobCount: 1}))
	require.NoError(t, f.manager.FinishRuns(context.Background(), now.Add(2*unfinishedPendingAge)))
	f.assertRun(t, "run-no-job", RunStatusFailed)
}

// A start that stopped after some devices leaves a run with fewer jobs than
// devices: its jobs run, but the run never reads completed.
func TestRefreshRun_PartlyStartedRunEndsFailedOnlyWhenItsStartIsOver(t *testing.T) {
	f := newLostOutcomeFixture(t)
	now := time.Now().UTC()
	require.NoError(t, f.runs.CreateRun(&RunRecord{RunID: "run-partly", TenantID: "t", CreatedAt: now, Status: RunStatusPending, JobCount: 2}))
	require.NoError(t, f.runs.CreateJob(&JobRecord{JobID: "job-partly", RunID: "run-partly", DeviceID: "dev", Status: JobStatusPending, CreatedAt: now}))

	require.NoError(t, f.manager.RecordJobResult(context.Background(), "run-partly", "job-partly", "", false, "", "", 0))
	f.assertRun(t, "run-partly", RunStatusPending)
	require.NoError(t, f.manager.FinishRuns(context.Background(), now.Add(2*unfinishedPendingAge)))
	f.assertRun(t, "run-partly", RunStatusFailed)
	assert.Equal(t, JobStatusCompleted, onlyJob(t, f.manager, "run-partly").Status)
}

// cancelDuringRecomputeStore cancels the run between the recompute's reads and its
// status write, as an operator's cancel on another node can.
type cancelDuringRecomputeStore struct{ RunStore }

func (s cancelDuringRecomputeStore) UpdateRunCounts(runID string, completed, failed int) error {
	if err := s.UpdateRunStatus(runID, RunStatusCancelled); err != nil {
		return err
	}
	return s.RunStore.UpdateRunCounts(runID, completed, failed)
}

func TestFinishRuns_DoesNotOverwriteACancel(t *testing.T) {
	f := newLostOutcomeFixture(t)
	runID, job := f.command(t, "dev-cancelled-run")
	_, err := f.runs.UpdateJobResult(job.JobID, JobStatusCompleted, "", "", "", 0)
	require.NoError(t, err)

	require.NoError(t, NewManager(cancelDuringRecomputeStore{f.runs}, f.queue).FinishRuns(context.Background(), f.start))
	f.assertRun(t, runID, RunStatusCancelled)
}

func TestExpireScriptJobs_LostOutcomeClosesAfterGrace(t *testing.T) {
	for _, state := range []scriptmodule.QueueState{
		scriptmodule.QueueStateCompleted, scriptmodule.QueueStateFailed, scriptmodule.QueueStateCancelled,
	} {
		t.Run(string(state), func(t *testing.T) {
			f := newLostOutcomeFixture(t)
			runID, job := f.command(t, "dev-lost")
			f.endEntry(t, job, state)

			assert.Empty(t, f.sweepAt(t, 0), "the outcome may still be on its way")
			assert.Empty(t, f.sweepAt(t, lostOutcomeGrace-time.Second))
			assertJobPending(t, f.manager, runID)

			closed := f.sweepAt(t, lostOutcomeGrace)
			require.Len(t, closed, 1)
			assert.Equal(t, ResultCodeNoResult, closed[0].ResultCode)
			assert.Equal(t, ScriptOutcomeLostDetail, closed[0].Detail)
			got := onlyJob(t, f.manager, runID)
			assert.Equal(t, JobStatusNoResult, got.Status)
			assert.Equal(t, ResultCodeNoResult, got.ResultCode)
			assert.Equal(t, ScriptOutcomeLostDetail, JobResultDetail(got))
			assert.NotNil(t, got.CompletedAt)
			f.assertRun(t, runID, RunStatusFailed)
		})
	}
}

func TestExpireScriptJobs_OutcomeRecordedWithinGraceStands(t *testing.T) {
	f := newLostOutcomeFixture(t)
	runID, job := f.command(t, "dev-slow")
	f.endEntry(t, job, scriptmodule.QueueStateCompleted)
	assert.Empty(t, f.sweepAt(t, 0))

	require.NoError(t, f.manager.RecordJobResult(context.Background(), runID, job.JobID, job.ExecutionID, false, "out", "", 0))
	assert.Empty(t, f.sweepAt(t, 2*lostOutcomeGrace))
	got := onlyJob(t, f.manager, runID)
	assert.Equal(t, JobStatusCompleted, got.Status)
	assert.Equal(t, "out", got.Output)
}

// A retry whose execution id could not be recorded on the job is found by the job
// id its queue entry carries.
func TestExpireScriptJobs_LostOutcomeWaitsForAnActiveRetry(t *testing.T) {
	f := newLostOutcomeFixture(t)
	runID, job := f.command(t, "dev-retrying")
	entries := f.queue.PeekForDevice("dev-retrying")
	require.Len(t, entries, 1)
	f.endEntry(t, job, scriptmodule.QueueStateFailed)
	require.NoError(t, f.queue.QueueExecution("dev-retrying", entries[0].RetryCopy("exec-retry")))

	assert.Empty(t, f.sweepAt(t, 0))
	assert.Empty(t, f.sweepAt(t, 2*lostOutcomeGrace))
	assertJobPending(t, f.manager, runID)

	require.NoError(t, f.queue.CancelExecution("dev-retrying", "exec-retry"))
	assert.Empty(t, f.sweepAt(t, 3*lostOutcomeGrace), "the grace starts when the retry ended")
	require.Len(t, f.sweepAt(t, 4*lostOutcomeGrace), 1)
}

func TestExpireScriptJobs_LostOutcomeNotClosedWhenTheQueueCannotBeRead(t *testing.T) {
	f := newLostOutcomeFixture(t)
	runID, job := f.command(t, "dev-unread")
	f.endEntry(t, job, scriptmodule.QueueStateFailed)
	assert.Empty(t, f.sweepAt(t, 0))

	f.lists.failList = true
	closed, err := f.manager.ExpireScriptJobs(context.Background(), f.start.Add(2*lostOutcomeGrace))
	require.ErrorIs(t, err, errStoreDown)
	assert.Empty(t, closed)
	assertJobPending(t, f.manager, runID)
}

// The controller stored the result code of a refusal, a rejection or an
// undeliverable script and failed before it ended the job: the job ends with it.
func TestExpireScriptJobs_StoredResultCodeIsKept(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		record         func(*Manager, string, *JobRecord) error
		detail, stderr string
	}{
		ResultCodeRefused: {
			record: func(m *Manager, runID string, j *JobRecord) error {
				return m.RecordJobRefused(ctx, runID, j.JobID, j.ExecutionID)
			},
			detail: "refused: locked down", stderr: "refused: locked down",
		},
		ResultCodeRejected: {
			record: func(m *Manager, runID string, j *JobRecord) error {
				return m.RecordJobRejected(ctx, runID, j.JobID, j.ExecutionID, "unauthenticated")
			},
			detail: "rejected by steward", stderr: "rejected by steward",
		},
		ResultCodeNotDelivered: {
			record: func(m *Manager, runID string, j *JobRecord) error {
				return m.RecordJobNotDelivered(ctx, runID, j.JobID, j.ExecutionID, "why")
			},
			stderr: notDeliveredReasonLost,
		},
		ResultCodeLockedRunUnsupported: {
			record: func(m *Manager, runID string, j *JobRecord) error {
				return m.RecordJobLockedRunUnsupported(ctx, runID, j.JobID, j.ExecutionID)
			},
			detail: ResultCodeDetail(ResultCodeLockedRunUnsupported), stderr: ResultCodeDetail(ResultCodeLockedRunUnsupported),
		},
	}
	for code, tc := range cases {
		t.Run(code, func(t *testing.T) {
			f := newLostOutcomeFixture(t)
			runID, job := f.command(t, "dev-coded")
			f.runs.failJobResult = true
			require.ErrorIs(t, tc.record(f.manager, runID, job), errStoreDown)
			f.runs.failJobResult = false

			assert.Empty(t, f.sweepAt(t, 0))
			assert.Empty(t, f.sweepAt(t, 2*lostOutcomeGrace), "its queue entry has not ended")

			f.endEntry(t, job, scriptmodule.QueueStateCancelled)
			assert.Empty(t, f.sweepAt(t, 3*lostOutcomeGrace))
			closed := f.sweepAt(t, 4*lostOutcomeGrace)
			require.Len(t, closed, 1)
			assert.Equal(t, code, closed[0].ResultCode)
			assert.Equal(t, tc.stderr, closed[0].Detail)
			got := onlyJob(t, f.manager, runID)
			assert.Equal(t, JobStatusFailed, got.Status)
			assert.Equal(t, code, got.ResultCode)
			assert.Equal(t, 1, got.ExitCode)
			assert.Equal(t, tc.stderr, got.Stderr)
			assert.Equal(t, tc.detail, JobResultDetail(got))
			f.assertRun(t, runID, RunStatusFailed)
		})
	}
}

// An expired entry does not hide a result code the job already carries.
func TestExpireScriptJobs_StoredResultCodeIsKeptWhenTheEntryExpired(t *testing.T) {
	f := newExpiryFixture(t)
	runs := &flakyRunStore{RunStore: f.store, failJobResult: true}
	f.manager = NewManager(runs, f.queue)
	runID, job := f.command(t, "dev-coded-expired")
	require.ErrorIs(t, f.manager.RecordJobRefused(context.Background(), runID, job.JobID, job.ExecutionID), errStoreDown)
	runs.failJobResult = false
	f.expireEntries(t)

	assert.Empty(t, f.sweep(t))
	closed, err := f.manager.ExpireScriptJobs(context.Background(), time.Now().UTC().Add(2*lostOutcomeGrace))
	require.NoError(t, err)
	require.Len(t, closed, 1)
	assert.Equal(t, ResultCodeRefused, onlyJob(t, f.manager, runID).ResultCode)
}

// Only the job's own send-tracked entry closes it.
func TestExpireScriptJobs_ForeignEndedEntryLeavesTheJobOpen(t *testing.T) {
	cases := map[string]struct {
		device, jobID string
		tracked       bool
	}{
		"no marker":    {device: "dev-own", jobID: "job-own"},
		"other job":    {device: "dev-own", jobID: "job-other", tracked: true},
		"other device": {device: "dev-other", jobID: "job-own", tracked: true},
	}
	for name, entry := range cases {
		t.Run(name, func(t *testing.T) {
			f := newLostOutcomeFixture(t)
			now := time.Now().UTC()
			require.NoError(t, f.runs.CreateRun(&RunRecord{RunID: "run-own", TenantID: "t", CreatedAt: now, Status: RunStatusRunning, JobCount: 1}))
			require.NoError(t, f.runs.CreateJob(&JobRecord{JobID: "job-own", RunID: "run-own", DeviceID: "dev-own",
				ExecutionID: "exec-own", Status: JobStatusPending, CreatedAt: now}))
			require.NoError(t, f.queue.QueueExecution(entry.device, &scriptmodule.QueuedExecution{
				ExecutionID: "exec-own", Shell: scriptmodule.ShellBash,
				Metadata: map[string]interface{}{"job_id": entry.jobID, scriptmodule.MetaJobSendTracked: entry.tracked},
			}))
			require.NoError(t, f.queue.CancelExecution(entry.device, "exec-own"))

			assert.Empty(t, f.sweepAt(t, 0))
			assert.Empty(t, f.sweepAt(t, 2*lostOutcomeGrace))
			assertJobPending(t, f.manager, "run-own")
		})
	}
}

// interruptedStart stores what a start leaves behind when the controller stops
// after it created a job and before it queued it.
func (f *lostOutcomeFixture) interruptedStart(t *testing.T, run *RunRecord, code string) string {
	t.Helper()
	now := time.Now().UTC()
	run.TenantID, run.CreatedAt, run.JobCount = "t", now, 1
	if run.Status == "" {
		run.Status = RunStatusPending
	}
	require.NoError(t, f.runs.CreateRun(run))
	require.NoError(t, f.runs.CreateJob(&JobRecord{JobID: "job-" + run.RunID, RunID: run.RunID, DeviceID: "dev",
		ExecutionID: "exec-" + run.RunID, Status: JobStatusPending, ResultCode: code, CreatedAt: now}))
	return run.RunID
}

func TestExpireScriptJobs_InterruptedStartEndsNoResult(t *testing.T) {
	for name, run := range map[string]*RunRecord{
		"inline":  {RunID: "run-inline", InlineContent: "echo hi", Shell: scriptmodule.ShellBash},
		"library": {RunID: "run-library", ScriptRef: "script-1"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newLostOutcomeFixture(t)
			runID := f.interruptedStart(t, run, "")

			closed := f.sweepAt(t, 0)
			require.Len(t, closed, 1)
			assert.Equal(t, ScriptStartInterruptedDetail, closed[0].Detail)
			got := onlyJob(t, f.manager, runID)
			assert.Equal(t, JobStatusNoResult, got.Status)
			assert.Equal(t, ResultCodeNoResult, got.ResultCode)
			assert.NotNil(t, got.CompletedAt)
			assert.Equal(t, ScriptStartInterruptedDetail, got.Stderr)
			assert.Equal(t, ScriptStartInterruptedDetail, JobResultDetail(got), "the API returns the stored sentence")
			for _, claim := range []string{"not run", "not sent", "sent"} {
				assert.NotContains(t, JobResultDetail(got), claim)
			}
			f.assertRun(t, runID, RunStatusFailed)
			assert.Empty(t, f.sweepAt(t, time.Hour))
		})
	}
}

func TestExpireScriptJobs_InterruptedStartIsLeftUntilTheMaximumAge(t *testing.T) {
	f := newLostOutcomeFixture(t)
	runID := f.interruptedStart(t, &RunRecord{RunID: "run-young"}, "")
	closed, err := f.manager.ExpireScriptJobs(context.Background(), time.Now().UTC().Add(f.maxAge-time.Minute))
	require.NoError(t, err)
	assert.Empty(t, closed)
	assertJobPending(t, f.manager, runID)
}

func TestExpireScriptJobs_InterruptedStartKeepsAStoredCode(t *testing.T) {
	cases := map[string]struct {
		job JobStatus
		run RunStatus
	}{
		ResultCodeDeduplicated: {job: JobStatusCancelled, run: RunStatusCancelled},
		ResultCodeRefused:      {job: JobStatusFailed, run: RunStatusFailed},
	}
	for code, want := range cases {
		t.Run(code, func(t *testing.T) {
			f := newLostOutcomeFixture(t)
			runID := f.interruptedStart(t, &RunRecord{RunID: "run-coded"}, code)

			require.Len(t, f.sweepAt(t, 0), 1)
			got := onlyJob(t, f.manager, runID)
			assert.Equal(t, want.job, got.Status)
			assert.Equal(t, code, got.ResultCode)
			assert.Equal(t, ResultCodeDetail(code), JobResultDetail(got))
			assert.NotNil(t, got.CompletedAt)
			f.assertRun(t, runID, want.run)
		})
	}
}

func TestExpireScriptJobs_NoEntryButNotAnInterruptedStartStaysOpen(t *testing.T) {
	t.Run("run is running", func(t *testing.T) {
		f := newLostOutcomeFixture(t)
		runID := f.interruptedStart(t, &RunRecord{RunID: "run-running", Status: RunStatusRunning}, "")
		assert.Empty(t, f.sweepAt(t, 0))
		assertJobPending(t, f.manager, runID)
	})
	t.Run("run cannot be read", func(t *testing.T) {
		f := newLostOutcomeFixture(t)
		runID := f.interruptedStart(t, &RunRecord{RunID: "run-unread"}, "")
		f.runs.failGetRun = true
		closed, err := f.manager.ExpireScriptJobs(context.Background(), f.start)
		require.ErrorIs(t, err, errStoreDown)
		assert.Empty(t, closed)
		f.runs.failGetRun = false
		assertJobPending(t, f.manager, runID)
	})
	t.Run("queue cannot be read", func(t *testing.T) {
		f := newLostOutcomeFixture(t)
		runID := f.interruptedStart(t, &RunRecord{RunID: "run-noqueue"}, "")
		f.lists.failGet = true
		closed, err := f.manager.ExpireScriptJobs(context.Background(), f.start)
		require.ErrorIs(t, err, errStoreDown)
		assert.Empty(t, closed)
		assertJobPending(t, f.manager, runID)
	})
}

// closeBeforeCancelStore closes the job through the real store right before the
// cancel's own write, as a sweep on another node can.
type closeBeforeCancelStore struct {
	RunStore
	jobID string
}

func (s *closeBeforeCancelStore) EndGrant(deviceID, executionID string) error {
	if _, err := s.ExpireJobIfStatus(s.jobID, JobStatusPending, ResultCodeNoResult, "", time.Now().UTC()); err != nil {
		return err
	}
	return s.RunStore.EndGrant(deviceID, executionID)
}

func TestCancelRun_KeepsTheOutcomeOfAJobClosedMeanwhile(t *testing.T) {
	f := newLostOutcomeFixture(t)
	runID, job := f.command(t, "dev-cancel-race")
	manager := NewManager(&closeBeforeCancelStore{RunStore: f.runs, jobID: job.JobID}, f.queue)

	require.NoError(t, manager.CancelRun(context.Background(), runID))

	got := onlyJob(t, f.manager, runID)
	assert.Equal(t, JobStatusNoResult, got.Status)
	assert.Equal(t, ResultCodeNoResult, got.ResultCode)
	f.assertRun(t, runID, RunStatusCancelled)
}
