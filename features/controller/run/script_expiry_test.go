// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// expiryMaxAge is the queue maxAge of the expiry tests: short enough that a test
// lets an entry expire, long enough that it is queued before it does.
const expiryMaxAge = 20 * time.Millisecond

// slowExpiryMaxAge is the maxAge of a test that must dequeue an entry before it
// expires: wide enough for a slow, race-instrumented run.
const slowExpiryMaxAge = 500 * time.Millisecond

// expiryFixture is a manager over a real sqlite run store and a real queue whose
// store the test holds, so it can expire entries as queue maintenance does.
type expiryFixture struct {
	store      *RunStoreSQL
	queueStore scriptmodule.QueueStore
	queue      *scriptmodule.ExecutionQueue
	manager    *Manager
	maxAge     time.Duration
}

func newExpiryFixture(t *testing.T) *expiryFixture {
	t.Helper()
	return newExpiryFixtureWithMaxAge(t, expiryMaxAge)
}

func newExpiryFixtureWithMaxAge(t *testing.T, maxAge time.Duration) *expiryFixture {
	t.Helper()
	store := singleConnRunStore(t)
	queueStore := scriptmodule.NewInMemoryQueueStore()
	queue := scriptmodule.NewExecutionQueue(scriptmodule.NewExecutionMonitor(), maxAge, queueStore, nil, 0)
	t.Cleanup(queue.Stop)
	return &expiryFixture{store: store, queueStore: queueStore, queue: queue, manager: NewManager(store, queue), maxAge: maxAge}
}

func (f *expiryFixture) command(t *testing.T, device string) (string, *JobRecord) {
	t.Helper()
	runID := startCommand(t, f.manager, f.queue, "echo hi", scriptmodule.ShellBash, device)
	return runID, onlyJob(t, f.manager, runID)
}

func (f *expiryFixture) expireEntries(t *testing.T) {
	t.Helper()
	time.Sleep(2 * f.maxAge)
	_, err := f.queueStore.CleanupExpired()
	require.NoError(t, err)
}

// sweep runs the script job sweep with a now past the maxAge bound.
func (f *expiryFixture) sweep(t *testing.T) []scriptmodule.ExpiredActionJob {
	t.Helper()
	closed, err := f.manager.ExpireScriptJobs(context.Background(), time.Now().UTC().Add(time.Second))
	require.NoError(t, err)
	return closed
}

func assertJobPending(t *testing.T, manager *Manager, runID string) {
	t.Helper()
	job := onlyJob(t, manager, runID)
	assert.Equal(t, JobStatusPending, job.Status)
	assert.Empty(t, job.ResultCode)
	assert.Nil(t, job.CompletedAt)
}

func TestSynthesizeCommandRunForDevices_MarksExecutionForSendTracking(t *testing.T) {
	f := newExpiryFixture(t)
	_, job := f.command(t, "dev-marked")

	entry, err := f.queue.LookupEntry(job.ExecutionID)
	require.NoError(t, err)
	assert.True(t, scriptmodule.JobSendTracked(entry.Metadata))

	// The shared queue store round-trips Metadata through JSON.
	payload, err := json.Marshal(entry)
	require.NoError(t, err)
	var decoded scriptmodule.QueueEntry
	require.NoError(t, json.Unmarshal(payload, &decoded))
	assert.True(t, scriptmodule.JobSendTracked(decoded.Metadata))
}

func TestExpireScriptJobs_ExpiredQueuedCommandClosesJobAndRun(t *testing.T) {
	f := newExpiryFixture(t)
	runID, job := f.command(t, "dev-expired")
	f.expireEntries(t)

	closed := f.sweep(t)
	require.Len(t, closed, 1)
	assert.Equal(t, job.JobID, closed[0].JobID)
	assert.Equal(t, runID, closed[0].RunID)
	assert.Equal(t, "dev-expired", closed[0].DeviceID)
	assert.Equal(t, "t", closed[0].TenantID)
	assert.Equal(t, ResultCodeExpired, closed[0].ResultCode)
	assert.Equal(t, ScriptExpiredDetail, closed[0].Detail)

	got := onlyJob(t, f.manager, runID)
	assert.Equal(t, JobStatusExpired, got.Status)
	assert.Equal(t, ResultCodeExpired, got.ResultCode)
	assert.NotNil(t, got.CompletedAt)
	assert.Equal(t, ScriptExpiredDetail, got.Stderr)
	assert.Equal(t, ScriptExpiredDetail, JobResultDetail(got))

	r, err := f.manager.GetRun(context.Background(), runID)
	require.NoError(t, err)
	assert.Equal(t, RunStatusFailed, r.Status)
	assert.Equal(t, 1, r.FailedJobs)
}

func TestExpireScriptJobs_SentCommandEndsNoResult(t *testing.T) {
	f := newExpiryFixture(t)
	runID, job := f.command(t, "dev-sent")
	stamped, err := f.manager.MarkScriptJobSent(context.Background(), runID, job.JobID, time.Now())
	require.NoError(t, err)
	require.True(t, stamped)
	f.expireEntries(t)

	closed := f.sweep(t)
	require.Len(t, closed, 1)
	assert.Equal(t, ResultCodeNoResult, closed[0].ResultCode)
	got := onlyJob(t, f.manager, runID)
	assert.Equal(t, JobStatusNoResult, got.Status)
	assert.Equal(t, ResultCodeNoResult, got.ResultCode)
	assert.NotNil(t, got.CompletedAt)
}

func TestExpireScriptJobs_ActiveOrFinishedJobNotTouched(t *testing.T) {
	f := newExpiryFixtureWithMaxAge(t, slowExpiryMaxAge)
	ctx := context.Background()
	queuedRun, _ := f.command(t, "dev-queued")
	dispatchedRun, _ := f.command(t, "dev-dispatched")
	_, err := f.queue.DequeueForDevice("dev-dispatched")
	require.NoError(t, err)
	doneRun, done := f.command(t, "dev-done")
	require.NoError(t, f.manager.RecordJobResult(ctx, doneRun, done.JobID, done.ExecutionID, false, "out", "", 0))

	// Nothing has been expired: a queued, a dispatched and a finished job stay.
	assert.Empty(t, f.sweep(t))
	assertJobPending(t, f.manager, queuedRun)
	assertJobPending(t, f.manager, dispatchedRun)

	f.expireEntries(t)
	require.Len(t, f.sweep(t), 1, "only the queued entry expires")
	assertJobPending(t, f.manager, dispatchedRun)
	assert.Equal(t, JobStatusCompleted, onlyJob(t, f.manager, doneRun).Status)
	assert.Empty(t, f.sweep(t), "a second sweep closes nothing more")
}

func TestExpireScriptJobs_JobYoungerThanMaxAgeNotListed(t *testing.T) {
	f := newExpiryFixture(t)
	runID, _ := f.command(t, "dev-young")
	f.expireEntries(t)

	closed, err := f.manager.ExpireScriptJobs(context.Background(), time.Now().UTC().Add(-time.Hour))
	require.NoError(t, err)
	assert.Empty(t, closed)
	assertJobPending(t, f.manager, runID)
}

func TestExpireScriptJobs_UnmarkedEntryLeftPending(t *testing.T) {
	f := newExpiryFixture(t)
	runID, jobID, execID := "run-old", "job-old", "exec-old"
	require.NoError(t, f.store.CreateRun(&RunRecord{RunID: runID, TenantID: "t", CreatedAt: time.Now().UTC(),
		Status: RunStatusRunning, JobCount: 1, InlineContent: "echo hi", Shell: scriptmodule.ShellBash}))
	require.NoError(t, f.store.CreateJob(&JobRecord{JobID: jobID, RunID: runID, DeviceID: "dev-old",
		ExecutionID: execID, Status: JobStatusPending, CreatedAt: time.Now().UTC()}))
	require.NoError(t, f.queue.QueueExecution("dev-old", &scriptmodule.QueuedExecution{
		ExecutionID: execID, Shell: scriptmodule.ShellBash,
		Metadata: map[string]interface{}{"workflow_run_id": runID, "job_id": jobID, "inline_script_content": "echo hi"},
	}))
	f.expireEntries(t)

	assert.Empty(t, f.sweep(t))
	assertJobPending(t, f.manager, runID)
}

func TestExpireScriptJobs_MissingEntryLeftPending(t *testing.T) {
	f := newExpiryFixture(t)
	require.NoError(t, f.store.CreateRun(&RunRecord{RunID: "run-gone", TenantID: "t", CreatedAt: time.Now().UTC(),
		Status: RunStatusRunning, JobCount: 1, InlineContent: "echo hi", Shell: scriptmodule.ShellBash}))
	require.NoError(t, f.store.CreateJob(&JobRecord{JobID: "job-gone", RunID: "run-gone", DeviceID: "dev-gone",
		ExecutionID: "exec-gone", Status: JobStatusPending, CreatedAt: time.Now().UTC().Add(-time.Hour)}))

	_, err := f.queue.LookupEntry("exec-gone")
	require.ErrorIs(t, err, scriptmodule.ErrQueueEntryNotFound)
	assert.Empty(t, f.sweep(t))
	assertJobPending(t, f.manager, "run-gone")
}

// Every script job whose queue entry expired is closed by one sweep, inline
// command or library script: a stamped one ends "no_result", one with no stamp
// ends "expired" with a detail that never says it was not run. A job that
// already finished stays as it is.
func TestExpireScriptJobs_ClosesInlineAndLibraryJobs(t *testing.T) {
	kinds := map[string]func(*testing.T, *expiryFixture, string) (string, *JobRecord){
		"inline": func(t *testing.T, f *expiryFixture, device string) (string, *JobRecord) {
			return f.command(t, device)
		},
		"library": func(t *testing.T, f *expiryFixture, device string) (string, *JobRecord) {
			t.Helper()
			runID, err := StartScriptStep(context.Background(), f.manager, f.queue, oneDeviceStep(device))
			require.NoError(t, err)
			return runID, onlyJob(t, f.manager, runID)
		},
	}
	outcomes := map[string]struct {
		stamped, finished bool
		status            JobStatus
		code, detail      string
		runStatus         RunStatus
	}{
		"not stamped": {status: JobStatusExpired, code: ResultCodeExpired, detail: ScriptExpiredDetail, runStatus: RunStatusFailed},
		"stamped": {stamped: true, status: JobStatusNoResult, code: ResultCodeNoResult,
			detail: "sent, no result reported", runStatus: RunStatusFailed},
		"finished": {stamped: true, finished: true, status: JobStatusCompleted, runStatus: RunStatusCompleted},
	}
	for kind, start := range kinds {
		for name, want := range outcomes {
			t.Run(kind+" "+name, func(t *testing.T) {
				ctx := context.Background()
				f := newExpiryFixture(t)
				runID, job := start(t, f, "dev-"+kind)
				entry, err := f.queue.LookupEntry(job.ExecutionID)
				require.NoError(t, err)
				require.True(t, scriptmodule.JobSendTracked(entry.Metadata))
				if want.stamped {
					stamped, serr := f.manager.MarkScriptJobSent(ctx, runID, job.JobID, time.Now())
					require.NoError(t, serr)
					require.True(t, stamped)
				}
				if want.finished {
					require.NoError(t, f.manager.RecordJobResult(ctx, runID, job.JobID, job.ExecutionID, false, "out", "", 0))
				}
				f.expireEntries(t)

				closed := f.sweep(t)
				if want.finished {
					assert.Empty(t, closed)
				} else {
					require.Len(t, closed, 1)
					assert.Equal(t, want.code, closed[0].ResultCode)
					assert.Equal(t, want.detail, closed[0].Detail)
				}

				got := onlyJob(t, f.manager, runID)
				assert.Equal(t, want.status, got.Status)
				assert.Equal(t, want.code, got.ResultCode)
				assert.Equal(t, want.detail, JobResultDetail(got))
				assert.NotNil(t, got.CompletedAt)
				assert.NotContains(t, got.Stderr+JobResultDetail(got), "not run")

				r, err := f.manager.GetRun(ctx, runID)
				require.NoError(t, err)
				assert.Equal(t, want.runStatus, r.Status)
			})
		}
	}
}

func TestJobResultDetail_ExpiredStewardActionKeepsNotRun(t *testing.T) {
	assert.Equal(t, "expired, not run", JobResultDetail(&JobRecord{ResultCode: ResultCodeExpired}))
}

func TestManager_RecordJobRetry(t *testing.T) {
	f := newExpiryFixture(t)
	ctx := context.Background()
	runID, job := f.command(t, "dev-retry")

	require.NoError(t, f.manager.RecordJobRetry(ctx, runID, job.JobID, "exec-retry"))
	got := onlyJob(t, f.manager, runID)
	assert.Equal(t, "exec-retry", got.ExecutionID)
	assert.Equal(t, JobStatusPending, got.Status)

	require.NoError(t, f.manager.RecordJobResult(ctx, runID, job.JobID, "exec-retry", false, "out", "", 0))
	require.NoError(t, f.manager.RecordJobRetry(ctx, runID, job.JobID, "exec-late"))
	assert.Equal(t, "exec-retry", onlyJob(t, f.manager, runID).ExecutionID, "a finished job is left as it is")
}

func TestExpireScriptJobs_NoQueueDoesNothing(t *testing.T) {
	closed, err := newTestSynthesisManager(t).ExpireScriptJobs(context.Background(), time.Now())
	require.NoError(t, err)
	assert.Empty(t, closed)
}

func TestExpireScriptJobs_TwoSweepsCloseOnce(t *testing.T) {
	store := singleConnRunStore(t)
	queueStore := scriptmodule.NewInMemoryQueueStore()
	node := func() (*Manager, *scriptmodule.ExecutionQueue) {
		queue := scriptmodule.NewExecutionQueue(scriptmodule.NewExecutionMonitor(), expiryMaxAge, queueStore, nil, 0)
		t.Cleanup(queue.Stop)
		manager := NewManager(NewSharedRunStore(sqliteScriptRunStore{s: store}, NewTestSecretBackend(t).Store(t), nil), queue)
		t.Cleanup(func() { _ = manager.Close() })
		return manager, queue
	}
	managerA, queueA := node()
	managerB, _ := node()

	runID, err := SynthesizeCommandRunForDevices(context.Background(), managerA, queueA,
		[]fleet.StewardResult{{ID: "dev-two", TenantID: "t"}}, "t", "u", fleet.Filter{},
		"echo hi", scriptmodule.ShellBash, nil, nil, nil, nil, "", time.Time{}, 0)
	require.NoError(t, err)
	time.Sleep(2 * expiryMaxAge)
	_, err = queueStore.CleanupExpired()
	require.NoError(t, err)

	at := time.Now().UTC().Add(time.Second)
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		closed []scriptmodule.ExpiredActionJob
	)
	for i := 0; i < 8; i++ {
		manager := managerA
		if i%2 == 1 {
			manager = managerB
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			jobs, err := manager.ExpireScriptJobs(context.Background(), at)
			assert.NoError(t, err)
			mu.Lock()
			defer mu.Unlock()
			closed = append(closed, jobs...)
		}()
	}
	wg.Wait()

	require.Len(t, closed, 1)
	assert.Equal(t, JobStatusExpired, onlyJob(t, managerB, runID).Status)
}

func TestManager_MarkScriptJobSent(t *testing.T) {
	f := newExpiryFixture(t)
	ctx := context.Background()
	runID, job := f.command(t, "dev-stamp")
	require.Nil(t, job.DispatchedAt)

	at := time.Now().UTC().Truncate(time.Microsecond)
	stamped, err := f.manager.MarkScriptJobSent(ctx, runID, job.JobID, at)
	require.NoError(t, err)
	assert.True(t, stamped)
	got := onlyJob(t, f.manager, runID)
	assert.Equal(t, JobStatusPending, got.Status)
	require.NotNil(t, got.DispatchedAt)
	assert.True(t, at.Equal(*got.DispatchedAt))

	stamped, err = f.manager.MarkScriptJobSent(ctx, runID, job.JobID, at.Add(time.Hour))
	require.NoError(t, err)
	assert.False(t, stamped, "only the first send is stamped")
	assert.True(t, at.Equal(*onlyJob(t, f.manager, runID).DispatchedAt))

	require.NoError(t, f.manager.ClearScriptJobSent(ctx, runID, job.JobID, at.Add(time.Hour)))
	assert.NotNil(t, onlyJob(t, f.manager, runID).DispatchedAt, "another send's time clears nothing")
	require.NoError(t, f.manager.ClearScriptJobSent(ctx, runID, job.JobID, at))
	assert.Nil(t, onlyJob(t, f.manager, runID).DispatchedAt)

	require.NoError(t, f.manager.RecordJobResult(ctx, runID, job.JobID, job.ExecutionID, false, "", "", 0))
	stamped, err = f.manager.MarkScriptJobSent(ctx, runID, job.JobID, at)
	require.NoError(t, err)
	assert.False(t, stamped, "a finished job is not stamped")
	assert.Nil(t, onlyJob(t, f.manager, runID).DispatchedAt)
}

func TestExpireScriptJobs_EntryOfAnotherJobOrDeviceLeftPending(t *testing.T) {
	cases := map[string]struct{ device, jobID string }{
		"other job":    {device: "dev-own", jobID: "job-other"},
		"other device": {device: "dev-other", jobID: "job-own"},
	}
	for name, entry := range cases {
		t.Run(name, func(t *testing.T) {
			f := newExpiryFixture(t)
			require.NoError(t, f.store.CreateRun(&RunRecord{RunID: "run-own", TenantID: "t", CreatedAt: time.Now().UTC(),
				Status: RunStatusRunning, JobCount: 1, InlineContent: "echo hi", Shell: scriptmodule.ShellBash}))
			require.NoError(t, f.store.CreateJob(&JobRecord{JobID: "job-own", RunID: "run-own", DeviceID: "dev-own",
				ExecutionID: "exec-own", Status: JobStatusPending, CreatedAt: time.Now().UTC()}))
			require.NoError(t, f.queue.QueueExecution(entry.device, &scriptmodule.QueuedExecution{
				ExecutionID: "exec-own", Shell: scriptmodule.ShellBash,
				Metadata: map[string]interface{}{"workflow_run_id": "run-own", "job_id": entry.jobID,
					"inline_script_content": "echo hi", scriptmodule.MetaJobSendTracked: true},
			}))
			f.expireEntries(t)

			assert.Empty(t, f.sweep(t))
			assertJobPending(t, f.manager, "run-own")
		})
	}
}
