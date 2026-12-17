// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dispatcher

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/run"
	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// The relay grant of a pinned execution holds the API scope prepare decided from
// the pinned content at this dispatch, and the execute_script command names the
// same scope so the steward starts its relay (Epic #6900).

// listLookup is an APIScopeLookup over a list the test changes.
type listLookup struct {
	mu    sync.Mutex
	scope []string
	err   error
}

func (l *listLookup) set(scope []string, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.scope, l.err = scope, err
}

func (l *listLookup) lookup(context.Context, script.APIScopeRequest) ([]string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.scope...), l.err
}

var scopeTestWorkflow = &script.ContentScopeWorkflow{OwnerTenant: "msp", ID: "wf-1", Version: "1.0.0", ContentHash: "abc"}

// newScopeEnv is newPinPrepareEnv with the run manager as the grant manager and
// lookup as the queue's APIScopeLookup.
func newScopeEnv(t *testing.T, lookup *listLookup) *pinPrepareEnv {
	t.Helper()
	e := newPinPrepareEnv(t)
	e.d.SetGrantManager(e.manager)
	e.q.SetAPIScopeLookup(lookup.lookup)
	return e
}

// trackedStep queues a workflow script step pinned to pin in workflow version
// scopeTestWorkflow, belonging to a run of one job.
func (e *pinPrepareEnv) trackedStep(t *testing.T, device, id string, pin run.ScriptRunPin) (runID string) {
	t.Helper()
	now := time.Now().UTC()
	runID = "run-" + id
	require.NoError(t, e.runs.CreateRun(&run.RunRecord{RunID: runID, TenantID: "tenant-a", CreatedAt: now, Status: run.RunStatusRunning, JobCount: 1,
		ScriptVersion: pin.Version, ScriptHash: pin.ContentHash}))
	require.NoError(t, e.runs.CreateJob(&run.JobRecord{JobID: "job-" + id, RunID: runID, DeviceID: device, ExecutionID: "exec-" + id,
		Status: run.JobStatusPending, CreatedAt: now, ScriptVersion: pin.Version, ScriptHash: pin.ContentHash}))
	qe := runTrackedExec("exec-"+id, "pinned-idem", runID, "job-"+id)
	qe.Metadata["tenant_id"] = "tenant-a"
	qe.WithPinStepScope("msp", pin.Version, pin.ApprovalHash, scopeTestWorkflow)
	require.NoError(t, e.q.QueueStepExecution(script.NewStepCapability(), device, qe))
	return runID
}

func (e *pinPrepareEnv) lastCommandScope(t *testing.T) interface{} {
	t.Helper()
	e.cp.mu.Lock()
	defer e.cp.mu.Unlock()
	require.NotEmpty(t, e.cp.sent)
	return e.cp.sent[len(e.cp.sent)-1].Command.Params["required_api_scope"]
}

func TestDispatcherScope_StepGrantHoldsTheScopeDecidedAtDispatch(t *testing.T) {
	lookup := &listLookup{scope: []string{"steward:list", "runs:read"}}
	e := newScopeEnv(t, lookup)
	pin := e.publish(t, "echo ok\n")
	e.trackedStep(t, "dev-1", "a", pin)

	// The list is narrowed after the step queued: the dispatch reads it again.
	lookup.set([]string{"runs:read"}, nil)
	e.d.dispatchForDevice(context.Background(), "dev-1")

	require.Equal(t, 1, e.cp.sentCount())
	assert.Equal(t, []string{"runs:read"}, e.lastCommandScope(t), "the command names the scope so the steward starts the relay")
	g, err := e.manager.LookupGrant("dev-1", "exec-a")
	require.NoError(t, err)
	assert.Equal(t, []string{"runs:read"}, g.Scope)
	assert.Equal(t, "tenant-a", g.TenantID)
}

func TestDispatcherScope_EmptyScopeCreatesNoGrantAndNoRelay(t *testing.T) {
	lookup := &listLookup{scope: []string{}}
	e := newScopeEnv(t, lookup)
	pin := e.publish(t, "echo ok\n")
	e.trackedStep(t, "dev-1", "b", pin)

	e.d.dispatchForDevice(context.Background(), "dev-1")

	require.Equal(t, 1, e.cp.sentCount())
	assert.Nil(t, e.lastCommandScope(t))
	_, err := e.manager.LookupGrant("dev-1", "exec-b")
	assert.ErrorIs(t, err, run.ErrGrantNotFound)
}

// A queued WithPin execution never holds more than the scope it named when it
// was queued, whatever the list says at dispatch.
func TestDispatcherScope_QueuedScopeIsNeverWidened(t *testing.T) {
	lookup := &listLookup{scope: []string{"runs:read", "steward:list", "workflow:read"}}
	e := newScopeEnv(t, lookup)
	pin := e.publish(t, "echo ok\n")
	qe := runTrackedExec("exec-q", "pinned-idem", "", "")
	qe.Metadata = map[string]interface{}{"tenant_id": "tenant-a", "required_api_scope": []string{"runs:read"}}
	qe.WithPin("msp", pin.Version, pin.ApprovalHash)
	require.NoError(t, e.q.QueueStepExecution(script.NewStepCapability(), "dev-1", qe))

	e.d.dispatchForDevice(context.Background(), "dev-1")

	g, err := e.manager.LookupGrant("dev-1", "exec-q")
	require.NoError(t, err)
	assert.Equal(t, []string{"runs:read"}, g.Scope)
}

func TestDispatcherScope_UnreadableListLeavesTheEntryQueued(t *testing.T) {
	lookup := &listLookup{err: errors.New("store unavailable")}
	e := newScopeEnv(t, lookup)
	pin := e.publish(t, "echo ok\n")
	runID := e.trackedStep(t, "dev-1", "c", pin)

	e.d.dispatchForDevice(context.Background(), "dev-1")

	e.requireRetryable(t, runID, "dev-1")
	_, err := e.manager.LookupGrant("dev-1", "exec-c")
	assert.ErrorIs(t, err, run.ErrGrantNotFound)

	// Once the list can be read the entry is delivered with it.
	lookup.set([]string{"steward:list"}, nil)
	e.d.dispatchForDevice(context.Background(), "dev-1")
	require.Equal(t, 1, e.cp.sentCount())
	g, err := e.manager.LookupGrant("dev-1", "exec-c")
	require.NoError(t, err)
	assert.Equal(t, []string{"steward:list"}, g.Scope)
}

func TestDispatcherScope_DamagedListFailsTheEntryForGood(t *testing.T) {
	lookup := &listLookup{err: fmt.Errorf("%w: decode: db-internal detail", script.ErrAPIScopeRecordDamaged)}
	e := newScopeEnv(t, lookup)
	pin := e.publish(t, "echo ok\n")
	runID := e.trackedStep(t, "dev-1", "d", pin)

	e.d.dispatchForDevice(context.Background(), "dev-1")

	e.requireEnded(t, runID, "dev-1", script.ReasonScopeDamaged, pin)
	assert.NotContains(t, e.onlyJob(t, runID).Stderr, "db-internal")
}

// A send fails, the list is narrowed, and the re-send of the same entry revives
// the grant with the narrowed scope.
func TestDispatcherScope_ResendRevivesTheGrantWithTheNewScope(t *testing.T) {
	lookup := &listLookup{scope: []string{"steward:list", "runs:read"}}
	e := newScopeEnv(t, lookup)
	pin := e.publish(t, "echo ok\n")
	e.trackedStep(t, "dev-1", "e", pin)

	e.cp.mu.Lock()
	e.cp.sendErr = errors.New("steward stream gone")
	e.cp.mu.Unlock()
	e.d.dispatchForDevice(context.Background(), "dev-1")
	_, err := e.manager.LookupGrant("dev-1", "exec-e")
	require.ErrorIs(t, err, run.ErrGrantConsumed, "the failed send ended the grant")

	lookup.set([]string{"runs:read"}, nil)
	e.cp.mu.Lock()
	e.cp.sendErr = nil
	e.cp.mu.Unlock()
	n, err := e.qstore.RequeueStale(requeueEveryDispatched)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	e.d.dispatchForDevice(context.Background(), "dev-1")

	require.Equal(t, 1, e.cp.sentCount())
	g, err := e.manager.LookupGrant("dev-1", "exec-e")
	require.NoError(t, err, "the re-send revived the grant")
	assert.Equal(t, []string{"runs:read"}, g.Scope, "with the scope decided at the re-send")
	assert.Equal(t, []string{"runs:read"}, e.lastCommandScope(t))
}

// A re-send while the first send's grant is still live narrows the grant to what
// the list allows now, and ends it when the list allows nothing; it never widens it.
func TestDispatcherScope_ResendNarrowsALiveGrant(t *testing.T) {
	lookup := &listLookup{scope: []string{"steward:list", "runs:read"}}
	e := newScopeEnv(t, lookup)
	pin := e.publish(t, "echo ok\n")
	e.trackedStep(t, "dev-1", "f", pin)
	resend := func() {
		t.Helper()
		e.d.releaseDevice("dev-1")
		n, err := e.qstore.RequeueStale(requeueEveryDispatched)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		e.d.dispatchForDevice(context.Background(), "dev-1")
	}

	e.d.dispatchForDevice(context.Background(), "dev-1")
	g, err := e.manager.LookupGrant("dev-1", "exec-f")
	require.NoError(t, err)
	require.Equal(t, []string{"steward:list", "runs:read"}, g.Scope)

	lookup.set([]string{"runs:read", "workflow:read"}, nil)
	resend()
	g, err = e.manager.LookupGrant("dev-1", "exec-f")
	require.NoError(t, err)
	assert.Equal(t, []string{"runs:read"}, g.Scope, "narrowed to old ∩ new, not widened by the new item")

	lookup.set([]string{}, nil)
	resend()
	_, err = e.manager.LookupGrant("dev-1", "exec-f")
	assert.ErrorIs(t, err, run.ErrGrantConsumed, "a list that allows nothing ends the live grant")
	assert.Nil(t, e.lastCommandScope(t))
}
