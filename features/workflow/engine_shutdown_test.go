// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// storeHold holds the first call that reaches it until release, and says when it came.
type storeHold struct {
	reached chan struct{}
	open    chan struct{}
	first   sync.Once
	opened  sync.Once
}

func newStoreHold() *storeHold {
	return &storeHold{reached: make(chan struct{}), open: make(chan struct{})}
}

func (h *storeHold) wait() {
	h.first.Do(func() {
		close(h.reached)
		<-h.open
	})
}

func (h *storeHold) release() { h.opened.Do(func() { close(h.open) }) }

// heldRunStore is a real execution store that keeps the status of each Save, in order, and
// holds the first Save when hold is set.
type heldRunStore struct {
	business.WorkflowExecutionStore
	hold  *storeHold
	mu    sync.Mutex
	saved []string
}

func (s *heldRunStore) Save(ctx context.Context, rec *business.WorkflowExecutionRecord) error {
	if s.hold != nil {
		s.hold.wait()
	}
	s.mu.Lock()
	s.saved = append(s.saved, rec.Status)
	s.mu.Unlock()
	return s.WorkflowExecutionStore.Save(ctx, rec)
}

func (s *heldRunStore) statuses() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.saved...)
}

// heldApprovalStore is a real approval store that holds the first GetApproval or ExpireDue
// whose hold is set.
type heldApprovalStore struct {
	business.ApprovalStore
	get, expire *storeHold
}

func (s *heldApprovalStore) GetApproval(ctx context.Context, tenantID, approvalID string) (*business.WorkflowApproval, error) {
	if s.get != nil {
		s.get.wait()
	}
	return s.ApprovalStore.GetApproval(ctx, tenantID, approvalID)
}

func (s *heldApprovalStore) ExpireDue(ctx context.Context, now time.Time) ([]*business.WorkflowApproval, error) {
	if s.expire != nil {
		s.expire.wait()
	}
	return s.ApprovalStore.ExpireDue(ctx, now)
}

// requireShutdownWaitsFor runs start, which reaches hold, and shuts e down meanwhile.
// Shutdown must not return before hold is released and start is done.
func requireShutdownWaitsFor(t *testing.T, e *Engine, hold *storeHold, start func()) {
	t.Helper()
	defer hold.release()
	started := make(chan struct{})
	go func() {
		defer close(started)
		start()
	}()
	<-hold.reached

	down := make(chan struct{})
	go func() {
		defer close(down)
		e.Shutdown()
	}()
	<-e.baseCtx.Done()
	select {
	case <-down:
		t.Fatal("Shutdown returned while a start was under way")
	case <-time.After(50 * time.Millisecond):
	}
	hold.release()
	<-down
	<-started
}

func TestShutdown_WaitsForARunThatIsStarting(t *testing.T) {
	hold := newStoreHold()
	store := &heldRunStore{WorkflowExecutionStore: openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db")), hold: hold}
	e := newExecutionStoreEngine(t, store)
	wf := Workflow{Name: "starting-wf", Steps: []Step{delayStep("slow", time.Minute)}}

	var exec *WorkflowExecution
	var err error
	requireShutdownWaitsFor(t, e, hold, func() { exec, err = runEdited(e, execStoreCtx(executionTestTenant), wf, nil) })

	require.NoError(t, err)
	awaitDone(t, exec)
	rec, err := store.Get(context.Background(), executionTestTenant, exec.ID)
	require.NoError(t, err)
	assert.Equal(t, string(StatusCancelled), rec.Status)
}

func TestShutdown_ARunStartedAfterItIsStoredAsCancelledOnly(t *testing.T) {
	store := &heldRunStore{WorkflowExecutionStore: openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))}
	e := newExecutionStoreEngine(t, store)
	e.Shutdown()

	wf := twoStepWorkflow("late-wf")
	wf.Timeout = time.Hour
	exec, err := runEdited(e, execStoreCtx(executionTestTenant), wf, nil)
	require.NoError(t, err)

	select {
	case <-exec.Done:
	default:
		t.Fatal("the run has ended when the start returns")
	}
	assert.Equal(t, StatusCancelled, exec.GetStatus())
	assert.NotNil(t, exec.GetEndTime())
	assert.ErrorIs(t, exec.Context.Err(), context.Canceled, "the run holds no timer")
	assert.Empty(t, exec.GetStepResults(), "no step ran")
	assert.Equal(t, []string{string(StatusCancelled)}, store.statuses(), "never stored as pending or running")
}

func TestShutdown_AGrantRunStartedAfterItHoldsNoBounds(t *testing.T) {
	e, scripts := newRestrictedEngine(t)
	e.Shutdown()

	exec, err := runRestricted(e, Workflow{Name: "late-wf", Steps: []Step{scriptStep("script")}}, nil)
	require.NoError(t, err)

	awaitDone(t, exec)
	assert.Equal(t, StatusCancelled, exec.GetStatus())
	assert.False(t, restrictedStateFrom(exec.Context).timer.Stop(), "the wall-time timer is stopped already")
	assert.Zero(t, scripts.runs.Load())
}

func TestShutdown_WaitsForAResumeThatIsStarting(t *testing.T) {
	h := newApprovalHarness(t)
	hold := newStoreHold()
	runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	first := h.engine(WithExecutionStore(runs), WithApprovalLease(time.Hour))
	_, rec := h.runToGate(first, gatedWorkflow(time.Minute), nil)
	h.decide(rec, business.ApprovalStatusApproved)
	first.approvalStore = &heldApprovalStore{ApprovalStore: h.store, get: hold}

	var run *WorkflowExecution
	var err error
	requireShutdownWaitsFor(t, first, hold, func() {
		run, err = first.ResumeFromApproval(context.Background(), rec.TenantID, rec.ApprovalID)
	})

	require.NoError(t, err)
	awaitDone(t, run)
	stored, err := runs.Get(context.Background(), rec.TenantID, rec.ExecutionID)
	require.NoError(t, err)
	assert.Equal(t, string(StatusCancelled), stored.Status)
}

// A resume that comes after Shutdown claims nothing, so another engine finishes the run at
// once and does not wait for a claim to lapse.
func TestShutdown_AResumeAfterItLeavesTheRunToAnotherEngine(t *testing.T) {
	ctx := context.Background()
	h := newApprovalHarness(t)
	runs := &heldRunStore{WorkflowExecutionStore: openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))}
	first := h.engine(WithExecutionStore(runs), WithApprovalLease(time.Hour))
	_, rec := h.runToGate(first, gatedWorkflow(time.Millisecond), nil)
	h.decide(rec, business.ApprovalStatusApproved)
	first.Shutdown()
	before := runs.statuses()

	_, err := first.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
	require.Error(t, err)
	assert.Equal(t, before, runs.statuses(), "nothing is stored on the run")
	assert.Empty(t, first.resuming, "the resume is not in flight on this engine")
	cur, err := h.store.GetApproval(ctx, rec.TenantID, rec.ApprovalID)
	require.NoError(t, err)
	assert.Empty(t, cur.ResumeClaimedBy)

	second := h.engine(WithExecutionStore(runs), WithApprovalLease(time.Hour))
	run, err := second.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
	require.NoError(t, err)
	awaitDone(t, run)
	assert.Equal(t, StatusCompleted, run.GetStatus())
}

func TestShutdown_WaitsForTheFirstApprovalSweep(t *testing.T) {
	h := newApprovalHarness(t)
	hold := newStoreHold()
	e := h.engine()
	e.approvalStore = &heldApprovalStore{ApprovalStore: h.store, expire: hold}

	requireShutdownWaitsFor(t, e, hold, func() { e.StartApprovalRecovery(context.Background(), time.Hour) })
}

func TestShutdown_NoApprovalSweepStartsAfterIt(t *testing.T) {
	h := newApprovalHarness(t)
	hold := newStoreHold()
	hold.release()
	e := h.engine()
	e.approvalStore = &heldApprovalStore{ApprovalStore: h.store, expire: hold}
	e.Shutdown()

	e.StartApprovalRecovery(context.Background(), time.Millisecond)
	select {
	case <-hold.reached:
		t.Fatal("a sweep ran after Shutdown")
	default:
	}
}
