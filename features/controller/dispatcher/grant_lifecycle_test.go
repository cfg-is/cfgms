// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package dispatcher

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/run"
	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// grantEnv is a Dispatcher over a real memory control plane whose relay grants
// live in a real SQLite run store, and whose run manager cancels in the same
// real execution queue the dispatcher drains. The steward client is not
// connected until the test connects it, so a send fails until then.
type grantEnv struct {
	d        *Dispatcher
	q        *script.ExecutionQueue
	mgr      *run.Manager
	store    *run.RunStoreSQL
	db       *sql.DB
	bus      *memory.Bus
	received chan *controlplaneTypes.SignedCommand
}

func newGrantEnv(t *testing.T) *grantEnv {
	t.Helper()
	ctx := context.Background()

	// Open the run database the way the controller does (sqlitefile.Open via
	// run.NewRunStoreSQLFromDSN): every pooled connection waits for a lock
	// instead of failing at once with SQLITE_BUSY. The dispatcher's re-send
	// goroutine after finishCompletion writes this file while the test does.
	db, err := sqlitefile.Open(filepath.Join(t.TempDir(), "runs.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	store := run.NewRunStoreSQL(db)
	require.NoError(t, store.Init(ctx))
	q := newTestQueue(t, nil)
	mgr := run.NewManager(store, q)

	bus := memory.NewBus()
	server := memory.New(memory.ModeServer)
	require.NoError(t, server.Initialize(ctx, map[string]interface{}{"bus": bus}))
	require.NoError(t, server.Start(ctx))
	t.Cleanup(func() { _ = server.Stop(context.Background()) })

	d, err := New(&Config{Queue: q, ControlPlane: server, PollInterval: 24 * time.Hour, Logger: logging.NewNoopLogger()})
	require.NoError(t, err)
	d.SetGrantManager(mgr)
	mgr.SetDeviceLockReleaser(d)
	return &grantEnv{d: d, q: q, mgr: mgr, store: store, db: db, bus: bus, received: make(chan *controlplaneTypes.SignedCommand, 4)}
}

func (e *grantEnv) connectSteward(t *testing.T, id string) {
	t.Helper()
	ctx := context.Background()
	client := memory.New(memory.ModeClient)
	require.NoError(t, client.Initialize(ctx, map[string]interface{}{"bus": e.bus, "steward_id": id}))
	require.NoError(t, client.Start(ctx))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	require.NoError(t, client.SubscribeCommands(ctx, id, func(_ context.Context, cmd *controlplaneTypes.SignedCommand) error {
		e.received <- cmd
		return nil
	}))
}

// dispatched queues exec for deviceID and dequeues it, as dispatchForDevice
// does before it sends, so the entry is the device's dispatched entry.
func (e *grantEnv) dispatched(t *testing.T, deviceID string, exec *script.QueuedExecution) *script.QueuedExecution {
	t.Helper()
	require.NoError(t, e.q.QueueStepExecution(script.NewStepCapability(), deviceID, exec))
	got, err := e.q.DequeueForDevice(deviceID)
	require.NoError(t, err)
	for _, x := range got {
		if x.ExecutionID == exec.ExecutionID {
			return x
		}
	}
	t.Fatalf("execution %s was not dequeued", exec.ExecutionID)
	return nil
}

// runWithJob records a running run with one running job for the execution, so
// CancelRun has something to cancel.
func (e *grantEnv) runWithJob(t *testing.T, runID, deviceID, executionID string) {
	t.Helper()
	now := time.Now().UTC()
	require.NoError(t, e.store.CreateRun(&run.RunRecord{RunID: runID, TenantID: "root/tenant-a", Status: run.RunStatusRunning, JobCount: 1, CreatedAt: now}))
	require.NoError(t, e.store.CreateJob(&run.JobRecord{JobID: "job-" + runID, RunID: runID, DeviceID: deviceID, ExecutionID: executionID, Status: run.JobStatusRunning, CreatedAt: now}))
}

func grantExec(id string, timeout time.Duration) *script.QueuedExecution {
	return &script.QueuedExecution{
		ExecutionID: id, ScriptID: "s1-" + id, ScriptRef: "s1-" + id, Shell: script.ShellBash, Timeout: timeout,
		Metadata: map[string]interface{}{
			"required_api_scope": []interface{}{"runs:read"},
			"tenant_id":          "root/tenant-a",
		},
	}
}

// inlineGrantExec is grantExec with an inline body, so dispatchForDevice can
// prepare it without a script repository.
func inlineGrantExec(id string) *script.QueuedExecution {
	return &script.QueuedExecution{
		ExecutionID: id, Shell: script.ShellBash, Timeout: 5 * time.Minute,
		Metadata: map[string]interface{}{
			"inline_script_content": "true",
			"required_api_scope":    []interface{}{"runs:read"},
			"tenant_id":             "root/tenant-a",
		},
	}
}

func TestGrantLifecycle_FailedSendEndsGrantAndResendRevivesIt(t *testing.T) {
	e := newGrantEnv(t)
	ctx := context.Background()
	exec := e.dispatched(t, "device-1", grantExec("exec-resend", 5*time.Minute))

	err := e.d.sendScriptCommand(ctx, "device-1", exec, scopedPrepared("runs:read"), false)
	require.Error(t, err, "the steward is not connected, so the send fails")
	_, err = e.mgr.LookupGrant("device-1", "exec-resend")
	assert.ErrorIs(t, err, run.ErrGrantConsumed, "a failed send must leave no usable grant")

	// The dispatched entry is sent again under the same execution id: the next
	// send revives the grant ended by the failed send.
	e.connectSteward(t, "device-1")
	require.NoError(t, e.d.sendScriptCommand(ctx, "device-1", exec, scopedPrepared("runs:read"), false))
	g, err := e.mgr.LookupGrant("device-1", "exec-resend")
	require.NoError(t, err, "the grant ended by the failed send is valid again")
	assert.Equal(t, "root/tenant-a", g.TenantID)
}

func TestGrantLifecycle_ResendNeverRevivesOrStretchesTheGrant(t *testing.T) {
	e := newGrantEnv(t)
	e.connectSteward(t, "device-1")
	ctx := context.Background()
	exec := e.dispatched(t, "device-1", grantExec("exec-again", 5*time.Minute))

	require.NoError(t, e.d.sendScriptCommand(ctx, "device-1", exec, scopedPrepared("runs:read"), false))
	first, err := e.mgr.LookupGrant("device-1", "exec-again")
	require.NoError(t, err)

	// A reconnect re-send of the dispatched entry keeps the first expiry.
	require.NoError(t, e.d.sendScriptCommand(ctx, "device-1", exec, scopedPrepared("runs:read"), false))
	again, err := e.mgr.LookupGrant("device-1", "exec-again")
	require.NoError(t, err)
	assert.True(t, first.ExpiresAt.Equal(again.ExpiresAt), "a re-send never extends the grant")
	assert.True(t, first.CreatedAt.Equal(again.CreatedAt))

	// Once the run reported completion, a re-send of its entry gets no grant.
	e.d.finishCompletion("exec-again", "device-1")
	require.NoError(t, e.d.sendScriptCommand(ctx, "device-1", exec, scopedPrepared("runs:read"), false))
	_, err = e.mgr.LookupGrant("device-1", "exec-again")
	assert.ErrorIs(t, err, run.ErrGrantConsumed, "a re-send after completion never revives the grant")
}

func TestGrantLifecycle_CompletionEndsOnlyTheDevicesGrant(t *testing.T) {
	e := newGrantEnv(t)
	e.connectSteward(t, "device-1")
	exec := e.dispatched(t, "device-1", grantExec("exec-done", 5*time.Minute))
	require.NoError(t, e.d.sendScriptCommand(context.Background(), "device-1", exec, scopedPrepared("runs:read"), false))
	_, err := e.mgr.LookupGrant("device-1", "exec-done")
	require.NoError(t, err)

	e.d.finishCompletion("exec-done", "device-2")
	_, err = e.mgr.LookupGrant("device-1", "exec-done")
	assert.NoError(t, err, "a completion from another device does not end the grant")

	e.d.finishCompletion("exec-done", "device-1")
	_, err = e.mgr.LookupGrant("device-1", "exec-done")
	assert.ErrorIs(t, err, run.ErrGrantConsumed, "the completion of the right device ends it")
}

// TestGrantLifecycle_CompletionOfAnotherExecutionKeepsTheLock dispatches a run
// through the real dispatcher, then has the steward report completion of an
// execution id it made up. The device lock stays with the running execution, so
// its dispatched entry is not sent again (each send would re-create its grant).
func TestGrantLifecycle_CompletionOfAnotherExecutionKeepsTheLock(t *testing.T) {
	e := newGrantEnv(t)
	e.connectSteward(t, "device-1")
	ctx := context.Background()
	require.NoError(t, e.q.QueueStepExecution(script.NewStepCapability(), "device-1", inlineGrantExec("exec-held")))

	e.d.dispatchForDevice(ctx, "device-1")
	select {
	case <-e.received:
	case <-time.After(5 * time.Second):
		t.Fatal("the execution was not sent")
	}
	// An unpinned inline entry decides no API scope, so dispatch made no grant: give
	// the running execution one, as a pinned execution's dispatch would.
	require.NoError(t, e.mgr.CreateGrant("device-1", "root/tenant-a", "exec-held", []string{"runs:read"}, time.Hour, business.RunOrigin{}))

	fake := &controlplaneTypes.Event{
		ID: "evt-fake", Type: controlplaneTypes.EventScriptCompleted, StewardID: "device-1", Timestamp: time.Now(),
		Details: map[string]interface{}{"execution_id": "exec-made-up", "exit_code": float64(0)},
	}
	require.NoError(t, e.d.handleCompletionEvent(ctx, fake))
	assert.False(t, e.d.tryAcquireDevice("device-1"), "a completion of another execution must not free the lock")
	e.d.lockMetaMu.Lock()
	holder := e.d.lockMetaMap["device-1"].executionID
	e.d.lockMetaMu.Unlock()
	assert.Equal(t, "exec-held", holder)

	// Nothing is sent again while the lock is held.
	e.d.dispatchForDevice(ctx, "device-1")
	select {
	case cmd := <-e.received:
		t.Fatalf("the running execution was sent again: %s", cmd.Command.ID)
	default:
	}
	_, err := e.mgr.LookupGrant("device-1", "exec-held")
	assert.NoError(t, err, "the running execution keeps its grant")

	real := &controlplaneTypes.Event{
		ID: "evt-real", Type: controlplaneTypes.EventScriptCompleted, StewardID: "device-1", Timestamp: time.Now(),
		Details: map[string]interface{}{"execution_id": "exec-held", "exit_code": float64(0)},
	}
	require.NoError(t, e.d.handleCompletionEvent(ctx, real))
	_, err = e.mgr.LookupGrant("device-1", "exec-held")
	assert.ErrorIs(t, err, run.ErrGrantConsumed)
	e.d.lockMetaMu.Lock()
	_, held := e.d.lockMetaMap["device-1"]
	e.d.lockMetaMu.Unlock()
	assert.False(t, held, "the completion of the holding execution frees the lock")
}

func TestGrantLifecycle_CancelEndsGrant(t *testing.T) {
	e := newGrantEnv(t)
	e.connectSteward(t, "device-1")
	e.runWithJob(t, "run-c", "device-1", "exec-cancel")
	exec := e.dispatched(t, "device-1", grantExec("exec-cancel", 5*time.Minute))

	require.NoError(t, e.d.sendScriptCommand(context.Background(), "device-1", exec, scopedPrepared("runs:read"), false))
	_, err := e.mgr.LookupGrant("device-1", "exec-cancel")
	require.NoError(t, err)

	require.NoError(t, e.mgr.CancelRun(context.Background(), "run-c"))
	_, err = e.mgr.LookupGrant("device-1", "exec-cancel")
	assert.ErrorIs(t, err, run.ErrGrantConsumed, "cancelling the run ends its grants")

	// A later re-send of the entry never revives it.
	require.NoError(t, e.mgr.CreateGrant("device-1", "root/tenant-a", "exec-cancel", []string{"runs:read"}, time.Minute, business.RunOrigin{}))
	_, err = e.mgr.LookupGrant("device-1", "exec-cancel")
	assert.ErrorIs(t, err, run.ErrGrantConsumed)
}

// TestGrantLifecycle_CancelBetweenDequeueAndSendSendsNothing cancels the run
// after the dispatcher dequeued its entry but before it created the grant: the
// cancel's EndGrant finds no grant. The send must then re-read the entry, end
// the grant it just created, and send nothing.
func TestGrantLifecycle_CancelBetweenDequeueAndSendSendsNothing(t *testing.T) {
	e := newGrantEnv(t)
	e.connectSteward(t, "device-1")
	e.runWithJob(t, "run-race", "device-1", "exec-race")
	exec := e.dispatched(t, "device-1", grantExec("exec-race", 5*time.Minute))

	require.NoError(t, e.mgr.CancelRun(context.Background(), "run-race"))
	_, err := e.mgr.LookupGrant("device-1", "exec-race")
	require.ErrorIs(t, err, run.ErrGrantNotFound, "the cancel ran before any grant existed")

	err = e.d.sendScriptCommand(context.Background(), "device-1", exec, scopedPrepared("runs:read"), false)
	require.ErrorIs(t, err, errExecutionNotDispatched)
	_, err = e.mgr.LookupGrant("device-1", "exec-race")
	assert.ErrorIs(t, err, run.ErrGrantConsumed, "the grant created for a cancelled execution is ended")
	select {
	case cmd := <-e.received:
		t.Fatalf("a cancelled execution was sent: %s", cmd.Command.ID)
	default:
	}

	// It stays ended for good.
	require.NoError(t, e.mgr.CreateGrant("device-1", "root/tenant-a", "exec-race", []string{"runs:read"}, time.Minute, business.RunOrigin{}))
	_, err = e.mgr.LookupGrant("device-1", "exec-race")
	assert.ErrorIs(t, err, run.ErrGrantConsumed)
}

// TestGrantLifecycle_CancelSurvivesAFailedGrantEnd makes the real run store
// refuse to end grants (a SQLite trigger aborts every update of the grant row)
// and cancels the run: the job and the run are still cancelled, the device lock
// is still released, and the failure is returned.
func TestGrantLifecycle_CancelSurvivesAFailedGrantEnd(t *testing.T) {
	e := newGrantEnv(t)
	e.connectSteward(t, "device-1")
	e.runWithJob(t, "run-f", "device-1", "exec-f")
	exec := e.dispatched(t, "device-1", grantExec("exec-f", 5*time.Minute))
	require.True(t, e.d.tryAcquireDevice("device-1"))
	e.d.setLockExecution("device-1", "exec-f", 5*time.Minute)
	require.NoError(t, e.d.sendScriptCommand(context.Background(), "device-1", exec, scopedPrepared("runs:read"), false))

	_, err := e.db.Exec(`CREATE TRIGGER refuse_grant_end BEFORE UPDATE ON execution_grants
BEGIN SELECT RAISE(ABORT, 'grant store unavailable'); END`)
	require.NoError(t, err)

	err = e.mgr.CancelRun(context.Background(), "run-f")
	require.Error(t, err, "the failed grant end is reported")
	assert.Contains(t, err.Error(), "end grant")

	r, getErr := e.mgr.GetRun(context.Background(), "run-f")
	require.NoError(t, getErr)
	assert.Equal(t, run.RunStatusCancelled, r.Status, "the run is cancelled although its grant could not be ended")
	jobs, listErr := e.mgr.ListRunJobs(context.Background(), "run-f")
	require.NoError(t, listErr)
	require.Len(t, jobs, 1)
	assert.Equal(t, run.JobStatusCancelled, jobs[0].Status)
	assert.True(t, e.d.tryAcquireDevice("device-1"), "the device lock is released")
}

func TestGrantLifecycle_LockSweepEndsGrant(t *testing.T) {
	e := newGrantEnv(t)
	e.connectSteward(t, "device-1")
	exec := e.dispatched(t, "device-1", grantExec("exec-sweep", 5*time.Minute))
	require.NoError(t, e.d.sendScriptCommand(context.Background(), "device-1", exec, scopedPrepared("runs:read"), false))

	// Hold the device lock for the execution, long past its lock lifetime.
	require.True(t, e.d.tryAcquireDevice("device-1"))
	e.d.lockMetaMu.Lock()
	e.d.lockMetaMap["device-1"] = lockMetaEntry{executionID: "exec-sweep", acquiredAt: time.Now().Add(-48 * time.Hour), lockTTL: time.Minute}
	e.d.lockMetaMu.Unlock()

	e.d.sweepExpiredLocks()
	_, err := e.mgr.LookupGrant("device-1", "exec-sweep")
	assert.ErrorIs(t, err, run.ErrGrantConsumed, "a lock released by the sweep ends the grant")

	// The swept execution's entry is still dispatched; a re-send never revives it.
	require.NoError(t, e.d.sendScriptCommand(context.Background(), "device-1", exec, scopedPrepared("runs:read"), false))
	_, err = e.mgr.LookupGrant("device-1", "exec-sweep")
	assert.ErrorIs(t, err, run.ErrGrantConsumed, "a re-send after the lock sweep never revives the grant")
}

func TestGrantLifecycle_TimeoutIsGrantLifetimeAndCapped(t *testing.T) {
	cases := []struct {
		name     string
		declared time.Duration
		want     time.Duration
	}{
		{"declared", 90 * time.Second, 90 * time.Second},
		{"none uses the steward default", 0, script.DefaultScriptTimeout},
		{"capped at 60 minutes", 3 * time.Hour, 60 * time.Minute},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newGrantEnv(t)
			e.connectSteward(t, "device-1")
			exec := e.dispatched(t, "device-1", grantExec("exec-ttl", tc.declared))
			require.NoError(t, e.d.sendScriptCommand(context.Background(), "device-1", exec, scopedPrepared("runs:read"), false))

			cmd := <-e.received
			assert.EqualValues(t, tc.want.Seconds(), cmd.Command.Params["timeout_seconds"])
			g, err := e.mgr.LookupGrant("device-1", "exec-ttl")
			require.NoError(t, err)
			assert.InDelta(t, tc.want.Seconds(), g.ExpiresAt.Sub(g.CreatedAt).Seconds(), 1, "grant lifetime equals timeout_seconds")
		})
	}
}

// TestGrantLifecycle_StoreWaitsForTheWriteLock proves the run store of every
// grant lifecycle test waits for a lock held by another pooled connection, as
// the dispatcher's re-send goroutine holds one while the test reads or writes
// grants. Without the lock wait the lookup fails at once with SQLITE_BUSY.
// It relies on the rollback journal sqlitefile uses today: under WAL a reader
// is not blocked by BEGIN EXCLUSIVE and the test would no longer prove the wait.
func TestGrantLifecycle_StoreWaitsForTheWriteLock(t *testing.T) {
	e := newGrantEnv(t)
	ctx := context.Background()

	holder, err := e.db.Conn(ctx)
	require.NoError(t, err)
	defer func() { _ = holder.Close() }()
	_, err = holder.ExecContext(ctx, "BEGIN EXCLUSIVE")
	require.NoError(t, err)

	// Commit only once the lookup holds a pooled connection (two in use: the
	// holder and the lookup), then hold the lock a little longer. A statement
	// blocked in SQLite's busy handler keeps its connection, so with the lock
	// wait the lookup is waiting when the commit lands; without it the lookup
	// has already failed with SQLITE_BUSY. A fixed sleep alone could commit
	// before the lookup starts and pass without proving any wait.
	committed := make(chan error, 1)
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for e.db.Stats().InUse < 2 && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond)
		_, err := holder.ExecContext(ctx, "COMMIT")
		committed <- err
	}()

	_, err = e.mgr.LookupGrant("device-1", "exec-unknown")
	require.NoError(t, <-committed)
	assert.Truef(t, errors.Is(err, run.ErrGrantNotFound),
		"the lookup waits for the exclusive lock and finds no grant, got %v", err)
}
