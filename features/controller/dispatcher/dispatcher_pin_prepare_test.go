// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dispatcher

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/run"
	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/logging"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// requeueEveryDispatched is a RequeueStale timeout that every dispatched
// entry exceeds, even when the clock has not moved since the dispatch
// (Windows clock ticks are coarse). RequeueStale re-queues an entry only
// when its age is strictly greater than the timeout, so 0 is not enough.
const requeueEveryDispatched = -time.Nanosecond

// pinPrepareEnv is a dispatcher over a real tenant script library, a real queue
// (its store is kept so the test can run the stale re-queue pass) and a real run
// manager as the completion sink.
type pinPrepareEnv struct {
	lib       *script.TenantScriptRepository
	cfgStore  cfgconfig.ConfigStore
	qstore    script.QueueStore
	q         *script.ExecutionQueue
	cp        *testControlPlane
	d         *Dispatcher
	runs      *run.RunStoreSQL
	manager   *run.Manager
	publisher *script.GitScriptRepository
	hook      *lockdownHook
}

// lockdownHook is the dispatcher's lockdown predicate seam: it never reports a
// lockdown, and runs onCheck (once) at the point after the entry was dequeued and
// before it is prepared.
type lockdownHook struct{ onCheck func() }

func (h *lockdownHook) IsLockedDown(context.Context, string) (bool, error) {
	if f := h.onCheck; f != nil {
		h.onCheck = nil
		f()
	}
	return false, nil
}

func newPinPrepareEnv(t *testing.T) *pinPrepareEnv {
	t.Helper()
	return newPinPrepareEnvWithMaxAge(t, time.Hour)
}

func newPinPrepareEnvWithMaxAge(t *testing.T, maxAge time.Duration) *pinPrepareEnv {
	t.Helper()
	db := mustOpenMemDB(t)
	db.SetMaxOpenConns(1)
	runs := run.NewRunStoreSQL(db)
	require.NoError(t, runs.Init(context.Background()))

	cfgStore := pkgtesting.SetupTestStorage(t).GetConfigStore()
	lib, err := script.NewTenantScriptRepository(cfgStore)
	require.NoError(t, err)
	publisher, err := lib.ForTenant("msp")
	require.NoError(t, err)

	qstore := script.NewInMemoryQueueStore()
	q := script.NewExecutionQueue(script.NewExecutionMonitor(), maxAge, qstore, lib, time.Hour)
	t.Cleanup(q.Stop)

	cp := &testControlPlane{}
	hook := &lockdownHook{}
	d, err := New(&Config{Queue: q, ControlPlane: cp, PollInterval: 24 * time.Hour, Logger: logging.NewLogger("debug"), Lockdown: hook})
	require.NoError(t, err)
	manager := run.NewManager(runs, q)
	manager.SetDeviceLockReleaser(d)
	d.SetRunCompletionSink(manager)
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	return &pinPrepareEnv{lib: lib, cfgStore: cfgStore, qstore: qstore, q: q, cp: cp, d: d, runs: runs, manager: manager, publisher: publisher, hook: hook}
}

// publish stores pinned-idem 1.0.0 in the msp library and returns the operator pin.
func (e *pinPrepareEnv) publish(t *testing.T, content string) run.ScriptRunPin {
	t.Helper()
	require.NoError(t, e.publisher.Create(pinnedLibraryScript(&script.Version{Major: 1}, content)))
	vs, err := e.publisher.Get("pinned-idem", "1.0.0")
	require.NoError(t, err)
	return run.ScriptRunPin{
		OwnerTenant: "msp", Version: "1.0.0",
		ApprovalHash: script.ScriptApprovalHash("msp", vs), ContentHash: vs.Hash,
	}
}

func (e *pinPrepareEnv) synthesize(t *testing.T, device string, pin run.ScriptRunPin) string {
	t.Helper()
	return e.stepRun(t, device, pin, nil)
}

// stepRun starts a run of pinned-idem on device as the script step of a workflow
// execution does, the one way a library script is queued (Epic #6900). The step's
// relay scope is decided at dispatch: the queue's lookup answers none.
func (e *pinPrepareEnv) stepRun(t *testing.T, device string, pin run.ScriptRunPin, meta *script.ScriptMetadata) string {
	t.Helper()
	e.q.SetAPIScopeLookup(func(context.Context, script.APIScopeRequest) ([]string, error) { return []string{}, nil })
	runID, err := run.StartScriptStep(context.Background(), e.manager, e.q, run.ScriptStep{
		Step: script.NewStepCapability(), Devices: []fleet.StewardResult{{ID: device, TenantID: "tenant-a"}},
		TenantID: "tenant-a", CreatedBy: "alice", ScriptRef: "pinned-idem", Shell: script.ShellBash,
		ScriptMeta: meta, Pin: pin, Workflow: &run.WorkflowOrigin{ExecutionID: "wf-exec-1", Name: "nightly"},
	})
	require.NoError(t, err)
	return runID
}

func (e *pinPrepareEnv) onlyJob(t *testing.T, runID string) *run.JobRecord {
	t.Helper()
	jobs, err := e.manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	return jobs[0]
}

func (e *pinPrepareEnv) lockHeld(device string) bool {
	e.d.lockMetaMu.Lock()
	defer e.d.lockMetaMu.Unlock()
	_, held := e.d.lockMetaMap[device]
	return held
}

// trackedPinned queues a pinned execution that belongs to a run of one job,
// without API access. scope, when set, is the required scope its metadata names.
func (e *pinPrepareEnv) trackedPinned(t *testing.T, device, id string, pin run.ScriptRunPin, scope []string) (runID string) {
	t.Helper()
	now := time.Now().UTC()
	runID = "run-" + id
	require.NoError(t, e.runs.CreateRun(&run.RunRecord{RunID: runID, TenantID: "tenant-a", CreatedAt: now, Status: run.RunStatusRunning, JobCount: 1,
		ScriptVersion: pin.Version, ScriptHash: pin.ContentHash}))
	require.NoError(t, e.runs.CreateJob(&run.JobRecord{JobID: "job-" + id, RunID: runID, DeviceID: device, ExecutionID: "exec-" + id,
		Status: run.JobStatusPending, CreatedAt: now, ScriptVersion: pin.Version, ScriptHash: pin.ContentHash}))
	qe := runTrackedExec("exec-"+id, "pinned-idem", runID, "job-"+id)
	qe.Metadata["tenant_id"] = "tenant-a"
	if scope != nil {
		qe.Metadata["required_api_scope"] = scope
	}
	qe.WithPinNoAPIAccess("msp", pin.Version, pin.ApprovalHash)
	require.NoError(t, e.q.QueueStepExecution(script.NewStepCapability(), device, qe))
	return runID
}

// requireEnded asserts the pinned job ended as failed and not delivered, with
// reason, still naming the pinned version, and that nothing is left to deliver or
// re-queue.
func (e *pinPrepareEnv) requireEnded(t *testing.T, runID, device, reason string, pin run.ScriptRunPin) {
	t.Helper()
	assert.Zero(t, e.cp.sentCount(), "no command reaches the steward")
	job := e.onlyJob(t, runID)
	assert.Equal(t, run.JobStatusFailed, job.Status)
	assert.Equal(t, reason, job.Stderr)
	assert.Equal(t, 1, job.ExitCode)
	assert.Equal(t, run.ResultCodeNotDelivered, job.ResultCode)
	assert.Equal(t, pin.Version, job.ScriptVersion)
	assert.Equal(t, pin.ContentHash, job.ScriptHash)
	got, err := e.manager.GetRun(context.Background(), runID)
	require.NoError(t, err)
	assert.Equal(t, run.RunStatusFailed, got.Status)
	e.requireNothingQueued(t, device)
}

func (e *pinPrepareEnv) requireNothingQueued(t *testing.T, device string) {
	t.Helper()
	assert.Zero(t, e.q.GetQueueDepth(device))
	_, err := e.qstore.RequeueStale(requeueEveryDispatched)
	require.NoError(t, err)
	assert.Zero(t, e.q.GetQueueDepth(device), "a maintenance pass finds nothing to re-queue")
	assert.False(t, e.lockHeld(device), "the device slot is free")
}

// requireNotStalled queues a later execution and lets the dispatcher pick it up
// the way production does, on the device's heartbeat.
func (e *pinPrepareEnv) requireNotStalled(t *testing.T, device string) {
	t.Helper()
	before := e.cp.sentCount()
	require.NoError(t, e.q.QueueStepExecution(script.NewStepCapability(), device, queuedExec("exec-later-"+device, "")))
	e.d.OnHeartbeat(device)
	require.Eventually(t, func() bool { return e.cp.sentCount() == before+1 }, 2*time.Second, 10*time.Millisecond,
		"the device dispatches its next execution")
}

// requireRetryable asserts a prepare failure left everything as it was: the job
// open, the entry present (and re-queued by maintenance), the slot free.
func (e *pinPrepareEnv) requireRetryable(t *testing.T, runID, device string) {
	t.Helper()
	assert.Zero(t, e.cp.sentCount())
	job := e.onlyJob(t, runID)
	assert.False(t, job.Status.IsTerminal())
	assert.Empty(t, job.Stderr)
	assert.Empty(t, job.ResultCode)
	require.Equal(t, 1, e.q.GetQueueDepth(device), "the entry stays")
	assert.False(t, e.lockHeld(device))
	n, err := e.qstore.RequeueStale(requeueEveryDispatched)
	require.NoError(t, err)
	assert.Equal(t, 1, n, "maintenance re-queues it")
}

// damageStoredVersion corrupts the stored record of the pinned version through the
// real config store.
func (e *pinPrepareEnv) damageStoredVersion(t *testing.T) {
	t.Helper()
	key := &cfgconfig.ConfigKey{TenantID: "msp", Namespace: "scripts", Name: "pinned-idem", Scope: "1.0.0"}
	entry, err := e.cfgStore.GetConfig(context.Background(), key)
	require.NoError(t, err)
	entry.Data = []byte("{not: [valid yaml")
	require.NoError(t, e.cfgStore.StoreConfig(context.Background(), entry))
}

// A failed privilege lookup fails closed but may clear: nothing is sent, the job
// and entry are untouched, and once the lookup works the same entry is delivered.
func TestDispatcher_PinnedPrivilegeLookupFailure_IsRetriedNotEnded(t *testing.T) {
	e := newPinPrepareEnv(t)
	pin := e.publish(t, "echo v1\n")
	var broken atomic.Bool
	broken.Store(true)
	e.q.SetPrivilegeScopeLookup(func(context.Context, string, *script.VersionedScript) ([]string, error) {
		if broken.Load() {
			return nil, errors.New("store unavailable")
		}
		return nil, nil
	})
	runID := e.trackedPinned(t, "device-1", "lk", pin, nil)

	e.d.dispatchForDevice(context.Background(), "device-1")
	e.requireRetryable(t, runID, "device-1")

	broken.Store(false)
	e.d.dispatchForDevice(context.Background(), "device-1")
	require.Equal(t, 1, e.cp.sentCount(), "the same entry is delivered once the cause is gone")
	execID, _ := e.cp.lastSent().Command.Params["execution_id"].(string)
	assert.Equal(t, "exec-lk", execID)
	assert.False(t, e.onlyJob(t, runID).Status.IsTerminal())
}

// A scope the script really requires is permanent for a run that may not use API
// access.
func TestDispatcher_PinnedDefiniteScopeRefusal_JobEndsNotDelivered(t *testing.T) {
	e := newPinPrepareEnv(t)
	pin := e.publish(t, "echo v1\n")
	runID := e.trackedPinned(t, "device-1", "sc", pin, []string{"workflow:run"})

	e.d.dispatchForDevice(context.Background(), "device-1")

	e.requireEnded(t, runID, "device-1", script.ReasonScopeDenied, pin)
	e.requireNotStalled(t, "device-1")
}

// The run is cancelled after the entry was taken for dispatch and before it is
// prepared; the prepare then fails for good. The entry is gone, the slot is free
// and the job stays cancelled.
func TestDispatcher_PinnedPrepareFailure_OnCancelledRunLeavesJobCancelled(t *testing.T) {
	e := newPinPrepareEnv(t)
	pin := e.publish(t, "echo v1\n")
	runID := e.synthesize(t, "device-1", pin)
	require.NoError(t, e.publisher.Delete("pinned-idem", "1.0.0"))
	e.hook.onCheck = func() { require.NoError(t, e.manager.CancelRun(context.Background(), runID)) }

	e.d.dispatchForDevice(context.Background(), "device-1")

	assert.Zero(t, e.cp.sentCount())
	job := e.onlyJob(t, runID)
	assert.Equal(t, run.JobStatusCancelled, job.Status)
	assert.Empty(t, job.ResultCode)
	assert.Empty(t, job.Stderr)
	e.requireNothingQueued(t, "device-1")
	e.requireNotStalled(t, "device-1")
}

// The retry of a failed idempotent run follows an attempt that ran on the device:
// when it can no longer be prepared the job fails without the not_delivered code
// and its text says an earlier attempt ran.
func TestDispatcher_PinnedRetryNotPreparable_JobFailsWithoutNotDeliveredCode(t *testing.T) {
	e := newPinPrepareEnv(t)
	pin := e.publish(t, "echo v1\n")
	runID := e.stepRun(t, "device-1", pin, &script.ScriptMetadata{ID: "pinned-idem", Idempotent: true})
	first := e.onlyJob(t, runID)

	e.d.OnHeartbeat("device-1")
	require.Eventually(t, func() bool { return e.cp.sentCount() == 1 }, 2*time.Second, 10*time.Millisecond)
	// The pinned version goes away while the first attempt runs; its failure
	// re-queues the retry, whose dispatch can then no longer prepare it.
	require.NoError(t, e.publisher.Delete("pinned-idem", "1.0.0"))
	require.NoError(t, e.cp.injectCompletion(context.Background(), "device-1", first.ExecutionID, 1))

	require.Eventually(t, func() bool { return e.onlyJob(t, runID).Status == run.JobStatusFailed }, 2*time.Second, 10*time.Millisecond)
	job := e.onlyJob(t, runID)
	assert.Empty(t, job.ResultCode)
	assert.Equal(t, script.RetryNotDeliveredText(script.ReasonPinMismatch), job.Stderr)
	assert.NotContains(t, job.Stderr, "nothing")
	assert.Equal(t, 1, e.cp.sentCount(), "only the first attempt was ever sent")
	assert.Eventually(t, func() bool { return e.q.GetQueueDepth("device-1") == 0 && !e.lockHeld("device-1") }, 2*time.Second, 10*time.Millisecond)
}

func TestDispatcher_UnpinnedPrepareFailure_LeavesEntryAndJob(t *testing.T) {
	e := newPinPrepareEnv(t)
	now := time.Now().UTC()
	require.NoError(t, e.runs.CreateRun(&run.RunRecord{RunID: "run-u", TenantID: "tenant-a", CreatedAt: now, Status: run.RunStatusRunning, JobCount: 1}))
	require.NoError(t, e.runs.CreateJob(&run.JobRecord{JobID: "job-u", RunID: "run-u", DeviceID: "device-1", ExecutionID: "exec-u", Status: run.JobStatusPending, CreatedAt: now}))
	qe := runTrackedExec("exec-u", "not-in-library", "run-u", "job-u")
	qe.Metadata["tenant_id"] = "tenant-a"
	require.NoError(t, e.q.QueueStepExecution(script.NewStepCapability(), "device-1", qe))

	e.d.dispatchForDevice(context.Background(), "device-1")

	assert.Zero(t, e.cp.sentCount())
	job := e.onlyJob(t, "run-u")
	assert.False(t, job.Status.IsTerminal())
	assert.Empty(t, job.Stderr)
	entries := e.q.PeekForDevice("device-1")
	require.Len(t, entries, 1, "the entry is left for the queue")
	assert.Equal(t, script.QueueStateDispatched, entries[0].State)
	assert.False(t, e.lockHeld("device-1"))
}

func TestDispatcher_PinnedPrepareFailure_WorkflowStepIsRemovedAndSlotFreed(t *testing.T) {
	e := newPinPrepareEnv(t)
	pin := e.publish(t, "echo v1\n")
	qe := queuedExec("exec-step", "pinned-idem")
	qe.Metadata = map[string]interface{}{"tenant_id": "tenant-a"}
	qe.WithPin("msp", "1.0.0", pin.ApprovalHash)
	require.NoError(t, e.q.QueueStepExecution(script.NewStepCapability(), "device-1", qe))
	require.NoError(t, e.publisher.Delete("pinned-idem", "1.0.0"))

	e.d.dispatchForDevice(context.Background(), "device-1")

	assert.Zero(t, e.cp.sentCount())
	e.requireNothingQueued(t, "device-1")
}
