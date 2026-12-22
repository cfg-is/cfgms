// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package dispatcher

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/run"
	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
	cpinterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// stampProbeControlPlane records the job's send stamp at the moment a command
// is handed to the real test control plane.
type stampProbeControlPlane struct {
	*testControlPlane
	probe func()
}

func (p *stampProbeControlPlane) SendCommand(ctx context.Context, cmd *controlplaneTypes.SignedCommand) error {
	p.probe()
	return p.testControlPlane.SendCommand(ctx, cmd)
}

type sendStampFixture struct {
	store      *run.RunStoreSQL
	queueStore script.QueueStore
	queue      *script.ExecutionQueue
	manager    *run.Manager
	cp         *stampProbeControlPlane
	d          *Dispatcher
}

func newSendStampFixture(t *testing.T, maxAge time.Duration) *sendStampFixture {
	t.Helper()
	db := mustOpenMemDB(t)
	db.SetMaxOpenConns(1) // an in-memory sqlite database is per connection
	f := &sendStampFixture{store: run.NewRunStoreSQL(db), queueStore: script.NewInMemoryQueueStore(),
		cp: &stampProbeControlPlane{testControlPlane: &testControlPlane{}, probe: func() {}}}
	require.NoError(t, f.store.Init(context.Background()))
	f.queue = script.NewExecutionQueue(script.NewExecutionMonitor(), maxAge, f.queueStore, nil, time.Hour)
	t.Cleanup(f.queue.Stop)

	d, err := New(&Config{
		Queue: f.queue, ControlPlane: f.cp, Signer: testCommandSigner{},
		PollInterval: 24 * time.Hour, Logger: logging.NewNoopLogger(),
	})
	require.NoError(t, err)
	f.d = d
	f.manager = run.NewManager(f.store, f.queue)
	f.manager.SetDeviceLockReleaser(d)
	d.SetRunCompletionSink(f.manager)
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)
	return f
}

func (f *sendStampFixture) command(t *testing.T, device string) string {
	t.Helper()
	runID, err := run.SynthesizeCommandRunForDevices(context.Background(), f.manager, f.queue,
		[]fleet.StewardResult{{ID: device, TenantID: "tenant-a"}}, "tenant-a", "admin", fleet.Filter{},
		"echo hi", script.ShellBash, nil, nil, nil, nil, "", time.Time{}, 0)
	require.NoError(t, err)
	return runID
}

func (f *sendStampFixture) job(t *testing.T, runID string) *run.JobRecord {
	t.Helper()
	jobs, err := f.manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	return jobs[0]
}

func TestDispatcher_StampsMarkedCommandJobBeforeSend(t *testing.T) {
	f := newSendStampFixture(t, time.Hour)
	runID := f.command(t, "steward-stamp")
	var atSend *time.Time
	f.cp.probe = func() { atSend = f.job(t, runID).DispatchedAt }

	f.d.dispatchForDevice(context.Background(), "steward-stamp")

	require.Equal(t, 1, f.cp.sentCount())
	assert.NotNil(t, atSend, "the job is stamped before the command is sent")
	job := f.job(t, runID)
	assert.NotNil(t, job.DispatchedAt)
	assert.Equal(t, run.JobStatusPending, job.Status)
	assert.NotContains(t, f.cp.lastSent().Command.Params, script.MetaJobSendTracked)
}

func TestDispatcher_UnmarkedExecutionIsNotStamped(t *testing.T) {
	f := newSendStampFixture(t, time.Hour)
	require.NoError(t, f.store.CreateRun(&run.RunRecord{RunID: "run-u", TenantID: "tenant-a",
		CreatedAt: time.Now().UTC(), Status: run.RunStatusRunning, JobCount: 1}))
	require.NoError(t, f.store.CreateJob(&run.JobRecord{JobID: "job-u", RunID: "run-u", DeviceID: "steward-u",
		ExecutionID: "exec-u", Status: run.JobStatusPending, CreatedAt: time.Now().UTC()}))
	require.NoError(t, f.queue.QueueExecution("steward-u", &script.QueuedExecution{
		ExecutionID: "exec-u", Shell: script.ShellBash,
		Metadata: map[string]interface{}{"workflow_run_id": "run-u", "job_id": "job-u", "inline_script_content": "echo hi"},
	}))

	f.d.dispatchForDevice(context.Background(), "steward-u")

	require.Equal(t, 1, f.cp.sentCount())
	assert.Nil(t, f.job(t, "run-u").DispatchedAt)
}

func TestDispatcher_FailedStampDoesNotSend(t *testing.T) {
	f := newSendStampFixture(t, time.Hour)
	runID := f.command(t, "steward-nostamp")
	executions, err := f.queue.DequeueForDevice("steward-nostamp")
	require.NoError(t, err)
	require.Len(t, executions, 1)
	prepared, err := f.queue.PrepareExecutionForDevice(context.Background(), "steward-nostamp", "", executions[0])
	require.NoError(t, err)
	require.NoError(t, f.store.Close())

	err = f.d.sendScriptCommand(context.Background(), "steward-nostamp", executions[0], prepared, false)

	require.ErrorContains(t, err, "mark script job sent", "run %s", runID)
	assert.Zero(t, f.cp.sentCount())
}

// expireUnacknowledged returns the dispatched entries to the queue and lets
// them expire, as queue maintenance does, then runs the sweep.
func (f *sendStampFixture) expireUnacknowledged(t *testing.T, maxAge time.Duration) {
	t.Helper()
	time.Sleep(2 * maxAge)
	_, err := f.queueStore.RequeueStale(0)
	require.NoError(t, err)
	_, err = f.queueStore.CleanupExpired()
	require.NoError(t, err)
	f.d.sweepActionJobsAt(context.Background(), time.Now().UTC().Add(time.Second))
}

func TestDispatcher_NotConnectedSendLeavesNoStamp(t *testing.T) {
	notSent := map[string]error{
		"not connected":      cpinterfaces.ErrStewardNotConnected,
		"status unavailable": cpinterfaces.ErrStewardStatusUnavailable,
	}
	for name, sendErr := range notSent {
		t.Run(name, func(t *testing.T) {
			const maxAge = 200 * time.Millisecond
			f := newSendStampFixture(t, maxAge)
			runID := f.command(t, "steward-offline")
			var atSend *time.Time
			f.cp.probe = func() { atSend = f.job(t, runID).DispatchedAt }
			f.cp.setSendErr(fmt.Errorf("steward steward-offline: %w", sendErr))

			f.d.dispatchForDevice(context.Background(), "steward-offline")

			assert.NotNil(t, atSend, "the job is stamped before the send attempt")
			assert.Nil(t, f.job(t, runID).DispatchedAt, "a command that never left is not recorded as sent")
			f.expireUnacknowledged(t, maxAge)
			assert.Equal(t, run.JobStatusExpired, f.job(t, runID).Status)
		})
	}
}

func TestDispatcher_NotConnectedWithUnknownPeerDeliveryKeepsStamp(t *testing.T) {
	const maxAge = 200 * time.Millisecond
	f := newSendStampFixture(t, maxAge)
	runID := f.command(t, "steward-peer")
	f.cp.setSendErr(fmt.Errorf("%w: %w", cpinterfaces.ErrStewardNotConnected, cpinterfaces.ErrDeliveryOutcomeUnknown))

	f.d.dispatchForDevice(context.Background(), "steward-peer")

	assert.NotNil(t, f.job(t, runID).DispatchedAt)
	f.expireUnacknowledged(t, maxAge)
	assert.Equal(t, run.JobStatusNoResult, f.job(t, runID).Status)
}

func TestDispatcher_OtherSendFailureKeepsStamp(t *testing.T) {
	const maxAge = 200 * time.Millisecond
	f := newSendStampFixture(t, maxAge)
	runID := f.command(t, "steward-broken")
	f.cp.setSendErr(errors.New("steward stream gone"))

	f.d.dispatchForDevice(context.Background(), "steward-broken")

	first := f.job(t, runID).DispatchedAt
	require.NotNil(t, first)

	// A later attempt that never leaves does not clear the earlier stamp.
	_, err := f.queueStore.RequeueStale(0)
	require.NoError(t, err)
	f.cp.setSendErr(cpinterfaces.ErrStewardNotConnected)
	f.d.dispatchForDevice(context.Background(), "steward-broken")
	require.NotNil(t, f.job(t, runID).DispatchedAt)
	assert.True(t, first.Equal(*f.job(t, runID).DispatchedAt))

	f.expireUnacknowledged(t, maxAge)
	assert.Equal(t, run.JobStatusNoResult, f.job(t, runID).Status)
}

func TestDispatcher_SecondSendDoesNotMoveStamp(t *testing.T) {
	f := newSendStampFixture(t, time.Hour)
	runID := f.command(t, "steward-twice")

	f.d.dispatchForDevice(context.Background(), "steward-twice")
	first := f.job(t, runID).DispatchedAt
	require.NotNil(t, first)

	time.Sleep(5 * time.Millisecond)
	_, err := f.queueStore.RequeueStale(0)
	require.NoError(t, err)
	f.d.releaseDevice("steward-twice")
	f.d.dispatchForDevice(context.Background(), "steward-twice")

	require.Equal(t, 2, f.cp.sentCount())
	assert.True(t, first.Equal(*f.job(t, runID).DispatchedAt))
}

func TestDispatcher_SweepClosesExpiredCommandJob(t *testing.T) {
	const maxAge = 20 * time.Millisecond
	f := newSendStampFixture(t, maxAge)
	runID := f.command(t, "steward-exp")
	time.Sleep(2 * maxAge)
	_, err := f.queueStore.CleanupExpired()
	require.NoError(t, err)

	f.d.sweepActionJobsAt(context.Background(), time.Now().UTC().Add(time.Second))

	job := f.job(t, runID)
	assert.Equal(t, run.JobStatusExpired, job.Status)
	assert.Equal(t, run.ResultCodeExpired, job.ResultCode)
}

// failFirstAttempt starts an idempotent library run, lets its first attempt be
// sent and stamped, and returns the run and that attempt's job.
func failFirstAttempt(t *testing.T, e *pinPrepareEnv) (string, *run.JobRecord) {
	t.Helper()
	pin := e.publish(t, "echo v1\n")
	runID := e.stepRun(t, "device-1", pin, &script.ScriptMetadata{ID: "pinned-idem", Idempotent: true})
	first := e.onlyJob(t, runID)
	require.Nil(t, first.DispatchedAt)
	e.d.OnHeartbeat("device-1")
	require.Eventually(t, func() bool { return e.cp.sentCount() == 1 }, 5*time.Second, 10*time.Millisecond)
	sent := e.onlyJob(t, runID)
	require.NotNil(t, sent.DispatchedAt, "the send of a library job stamps it")
	require.Equal(t, run.JobStatusPending, sent.Status)
	return runID, sent
}

func TestDispatcher_IdempotentRetryIsRecordedOnJobAndSwept(t *testing.T) {
	const maxAge = 2 * time.Second
	e := newPinPrepareEnvWithMaxAge(t, maxAge)
	runID, first := failFirstAttempt(t, e)

	require.NoError(t, e.cp.injectCompletion(context.Background(), "device-1", first.ExecutionID, 1))
	require.Eventually(t, func() bool { return e.cp.sentCount() == 2 }, 5*time.Second, 10*time.Millisecond)

	retried := e.onlyJob(t, runID)
	entries := e.q.PeekForDevice("device-1")
	require.Len(t, entries, 1)
	assert.NotEqual(t, first.ExecutionID, retried.ExecutionID)
	assert.Equal(t, entries[0].ExecutionID, retried.ExecutionID, "the job names the retry's execution")
	require.NotNil(t, retried.DispatchedAt)
	assert.True(t, first.DispatchedAt.Equal(*retried.DispatchedAt), "the first send is the one recorded")

	time.Sleep(maxAge + 100*time.Millisecond)
	_, err := e.qstore.RequeueStale(0)
	require.NoError(t, err)
	_, err = e.qstore.CleanupExpired()
	require.NoError(t, err)
	e.d.sweepActionJobsAt(context.Background(), time.Now().UTC().Add(time.Second))

	job := e.onlyJob(t, runID)
	assert.Equal(t, run.JobStatusNoResult, job.Status)
	assert.Equal(t, run.ResultCodeNoResult, job.ResultCode)
	r, err := e.manager.GetRun(context.Background(), runID)
	require.NoError(t, err)
	assert.Equal(t, run.RunStatusFailed, r.Status)
}

func TestDispatcher_IdempotentRetryStandsWhenItCannotBeRecorded(t *testing.T) {
	e := newPinPrepareEnv(t)
	_, first := failFirstAttempt(t, e)
	require.NoError(t, e.runs.Close())

	require.NoError(t, e.cp.injectCompletion(context.Background(), "device-1", first.ExecutionID, 1))

	require.Eventually(t, func() bool {
		entries := e.q.PeekForDevice("device-1")
		return len(entries) == 1 && entries[0].ExecutionID != first.ExecutionID
	}, 5*time.Second, 10*time.Millisecond, "the retry stays queued")
}
