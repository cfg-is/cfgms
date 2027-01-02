// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// cancelAtFirstSave is a real execution store that cancels a run when its first record, the
// pending one, is saved. The engine starts the run's goroutine only after that save. It lists
// every status saved.
type cancelAtFirstSave struct {
	business.WorkflowExecutionStore
	cancel func(executionID string)
	mu     sync.Mutex
	saved  []string
}

func (s *cancelAtFirstSave) Save(ctx context.Context, rec *business.WorkflowExecutionRecord) error {
	s.mu.Lock()
	first := len(s.saved) == 0
	s.saved = append(s.saved, rec.Status)
	s.mu.Unlock()
	if first {
		s.cancel(rec.ExecutionID)
	}
	return s.WorkflowExecutionStore.Save(ctx, rec)
}

func (s *cancelAtFirstSave) statuses() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.saved...)
}

// A run cancelled while it is pending is cancelled from then on: neither the run nor its
// stored record is running again, and no step runs.
func TestCancel_APendingRunStaysCancelled(t *testing.T) {
	t.Parallel()
	store := &cancelAtFirstSave{WorkflowExecutionStore: openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))}
	e := newExecutionStoreEngine(t, store)
	cancelled := make(chan error, 1)
	store.cancel = func(id string) {
		// The save holds the lock that CancelExecution takes to store the cancelled run, so
		// the cancel runs beside it and this waits only until the run is cancelled.
		go func() { cancelled <- e.CancelExecution(id) }()
		e.mutex.RLock()
		run := e.executions[id]
		e.mutex.RUnlock()
		eventually(t, "the run is cancelled", func() bool { return run.GetStatus() == StatusCancelled })
	}
	run, err := runEdited(e, execStoreCtx(executionTestTenant), twoStepWorkflow("wf"), nil)
	require.NoError(t, err)
	require.NoError(t, <-cancelled)
	awaitDone(t, run)

	assert.Equal(t, StatusCancelled, run.GetStatus())
	assert.Empty(t, run.GetStepResults(), "no step ran")
	saved := store.statuses()
	require.NotEmpty(t, saved)
	assert.Equal(t, string(StatusPending), saved[0])
	assert.NotContains(t, saved, string(StatusRunning))
	stored, err := store.Get(context.Background(), executionTestTenant, run.ID)
	require.NoError(t, err)
	assert.Equal(t, string(StatusCancelled), stored.Status)
}

// cancelAtGate is a real approval store that cancels a run while its approval number at is
// stored. The cancel has begun when the store answers.
type cancelAtGate struct {
	business.ApprovalStore
	at        int
	approve   bool // the approval is approved before the cancel can close it
	claim     bool // another node claims it too
	then      func(rec *business.WorkflowApproval) error
	engine    *Engine
	created   int
	cancelled chan error
}

func (s *cancelAtGate) CreateApproval(ctx context.Context, rec *business.WorkflowApproval) error {
	if err := s.ApprovalStore.CreateApproval(ctx, rec); err != nil {
		return err
	}
	if s.created++; s.created == s.at {
		s.engine.mutex.RLock()
		run := s.engine.executions[rec.ExecutionID]
		s.engine.mutex.RUnlock()
		go func() { s.cancelled <- s.engine.CancelExecution(rec.ExecutionID) }()
		<-run.Context.Done()
		if s.approve {
			if err := s.DecideApproval(ctx, rec.TenantID, rec.ApprovalID, business.ApprovalStatusApproved, "alice", "", time.Now()); err != nil {
				return err
			}
		}
		if s.then != nil {
			return s.then(rec)
		}
		if s.claim {
			return s.ClaimResume(ctx, rec.TenantID, rec.ApprovalID, "other-node", time.Now(), time.Minute)
		}
	}
	return nil
}

// An approval that comes while a cancelled run stores its gate starts nothing, and the cancel
// is reported as done.
func TestCancel_AnApprovalDuringTheCancelStartsNothing(t *testing.T) {
	h := newApprovalHarness(t)
	store := &cancelAtGate{ApprovalStore: h.store, at: 1, approve: true, cancelled: make(chan error, 1)}
	e := h.engine()
	e.approvalStore, store.engine = store, e
	run, err := runEdited(e, tenantCtx(), gatedWorkflow(time.Millisecond), nil)
	require.NoError(t, err)
	awaitDone(t, run)
	require.NoError(t, <-store.cancelled)
	assert.Equal(t, StatusCancelled, run.GetStatus())
	unresumed, err := h.store.ListUnresumed(context.Background(), time.Now().Add(time.Hour), time.Minute)
	require.NoError(t, err)
	assert.Empty(t, unresumed)
}

// A cancel that comes while another node takes the run on from its gate is refused: this node
// lets go of its copy, and the claim of the other node stays.
func TestCancel_ARunClaimedElsewhereDuringTheCancelIsNotCancelled(t *testing.T) {
	h := newApprovalHarness(t)
	store := &cancelAtGate{ApprovalStore: h.store, at: 1, approve: true, claim: true, cancelled: make(chan error, 1)}
	e := h.engine()
	e.approvalStore, store.engine = store, e
	run, err := runEdited(e, tenantCtx(), gatedWorkflow(time.Millisecond), nil)
	require.NoError(t, err)
	awaitDone(t, run)
	require.ErrorIs(t, <-store.cancelled, business.ErrApprovalAlreadyDecided)
	assert.Nil(t, heldExecution(e, run.ID), "the stored state answers for the run")
	assertOpenClaims(t, h, 1)
}

// A run that another node took on during such a cancel goes on there past its next gate: this
// node stores nothing of its own copy.
func TestCancel_ARunClaimedElsewhereReachesItsNextGate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newApprovalHarness(t)
	runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	store := &cancelAtGate{ApprovalStore: h.store, at: 1, approve: true, cancelled: make(chan error, 1)}
	e, other := h.engine(WithExecutionStore(runs)), h.engine(WithExecutionStore(runs))
	permitEveryStep(other)
	resumed := make(chan *WorkflowExecution, 1)
	store.then = func(rec *business.WorkflowApproval) error {
		run, err := other.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
		resumed <- run
		return err
	}
	e.approvalStore, store.engine = store, e
	run, err := runEdited(e, tenantCtx(), twoGateWorkflow(time.Millisecond), nil)
	require.NoError(t, err)
	awaitDone(t, run)
	require.ErrorIs(t, <-store.cancelled, business.ErrApprovalAlreadyDecided)
	awaitDone(t, <-resumed)
	assert.Equal(t, StatusAwaitingApproval, execStatus(e, run.ID), "both nodes answer the stored state")

	second := approvalID(run.ID, "s3")
	require.NoError(t, h.store.DecideApproval(ctx, approvalTestTenant, second, business.ApprovalStatusApproved, "alice", "", time.Now()))
	done, err := other.ResumeFromApproval(ctx, approvalTestTenant, second)
	require.NoError(t, err)
	awaitDone(t, done)
	assert.Equal(t, StatusCompleted, done.GetStatus())
}

// A claim of another node that has lapsed, because that node stopped or could not start, does
// not keep a run from being cancelled on the node that still runs its steps.
func TestCancel_ALapsedClaimOfAnotherNodeDoesNotStopTheCancel(t *testing.T) {
	ctx := context.Background()
	h := newApprovalHarness(t)
	runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	e := h.engine(WithExecutionStore(runs))
	_, rec := h.runToGate(e, gatedWorkflow(time.Minute), nil)
	h.decide(rec, business.ApprovalStatusApproved)
	run, err := e.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
	require.NoError(t, err)
	e.approvalLease = 50 * time.Millisecond
	time.Sleep(60 * time.Millisecond)
	require.NoError(t, h.store.ClaimResume(ctx, rec.TenantID, rec.ApprovalID, "gone", time.Now(), e.approvalLease))
	time.Sleep(60 * time.Millisecond)

	require.NoError(t, e.CancelExecution(run.ID))
	awaitDone(t, run)
	assert.Equal(t, StatusCancelled, execStatus(e, run.ID))
	assertOpenClaims(t, h, 0)
}

// A run whose steps another node ran to their end is not cancelled on the node whose claim had
// lapsed, however long ago that was. The stored end stays.
func TestCancel_ARunFinishedByAnotherNodeKeepsItsEnd(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newApprovalHarness(t)
	runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	slow, other := h.engine(WithExecutionStore(runs)), h.engine(WithExecutionStore(runs), WithApprovalLease(time.Nanosecond))
	_, rec := h.runToGate(slow, gatedWorkflow(time.Minute), nil)
	h.decide(rec, business.ApprovalStatusApproved)
	run, err := slow.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
	require.NoError(t, err)
	stored, err := runs.Get(ctx, rec.TenantID, run.ID)
	require.NoError(t, err)
	stored.Status = string(StatusCompleted)
	require.NoError(t, runs.Save(ctx, stored))
	require.NoError(t, h.store.ClaimResume(ctx, rec.TenantID, rec.ApprovalID, other.nodeID, time.Now(), time.Nanosecond))
	require.NoError(t, h.store.MarkResumed(ctx, rec.TenantID, rec.ApprovalID, time.Now()))
	slow.approvalLease = time.Nanosecond

	require.ErrorIs(t, slow.CancelExecution(run.ID), business.ErrApprovalAlreadyDecided)
	awaitDone(t, run)
	assert.Equal(t, StatusCompleted, execStatus(slow, run.ID))
}

// A run bound to a grant that is cancelled while it stores its gate ends its binding once,
// after the cancel found that no other node has the run. Until then the run goes on for whoever
// started it.
func TestCancel_AtAGateSettlesTheGrantBinding(t *testing.T) {
	for _, elsewhere := range []bool{false, true} {
		t.Run(fmt.Sprintf("elsewhere=%t", elsewhere), func(t *testing.T) {
			h := newApprovalHarness(t)
			ended := 0
			e := h.engine(WithRunBindingEnd(func(context.Context, RestrictedRun) { ended++ }))
			_, rec := h.runToGate(h.engine(), gatedWorkflow(time.Millisecond), nil)
			run := &WorkflowExecution{ID: rec.ExecutionID, TenantID: rec.TenantID, Status: StatusRunning,
				Context: context.Background(), Cancel: func() {}, Restricted: &RestrictedRun{}}
			gate := &approvalGate{approval: rec}
			run.gates = []*approvalGate{gate}
			run.waitsFor.Store(gate)
			run.unsettled.Store(true)
			e.executions[run.ID] = run
			if elsewhere {
				h.decide(rec, business.ApprovalStatusApproved)
				require.NoError(t, h.store.ClaimResume(context.Background(), rec.TenantID, rec.ApprovalID, "other-node", time.Now(), time.Minute))
			}
			assert.True(t, run.GoesOn(), "not settled")
			err := e.CancelExecution(run.ID)
			assert.Equal(t, elsewhere, run.GoesOn())
			if elsewhere {
				require.ErrorIs(t, err, business.ErrApprovalAlreadyDecided)
				assert.Zero(t, ended, "the binding is the other node's")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, 1, ended)
		})
	}
}

// overBeforeMark is a real approval store that reads the stored run before each MarkResumed.
// The cancel and the end of the resumed steps can both call it at the same time.
type overBeforeMark struct {
	business.ApprovalStore
	engine *Engine
	mu     sync.Mutex
	over   []bool
}

func (s *overBeforeMark) MarkResumed(ctx context.Context, tenantID, approvalID string, now time.Time) error {
	rec, err := s.GetApproval(ctx, tenantID, approvalID)
	if err != nil {
		return err
	}
	stored, err := s.engine.storedExecution(ctx, tenantID, rec.ExecutionID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.over = append(s.over, stored.over)
	s.mu.Unlock()
	return s.ApprovalStore.MarkResumed(ctx, tenantID, approvalID, now)
}

// The stored run says that it is over before its approval is closed, so a node that stops in
// between leaves nothing that another node would continue.
func TestCancel_StoresTheRunBeforeItClosesTheClaim(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newApprovalHarness(t)
	store := &overBeforeMark{ApprovalStore: h.store}
	e := h.engine(WithExecutionStore(openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))))
	e.approvalStore, store.engine = store, e
	_, rec := h.runToGate(e, gatedWorkflow(time.Minute), nil)
	h.decide(rec, business.ApprovalStatusApproved)
	run, err := e.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
	require.NoError(t, err)
	require.NoError(t, e.CancelExecution(run.ID))
	awaitDone(t, run)
	e.Shutdown()
	require.NotEmpty(t, store.over)
	assert.NotContains(t, store.over, false)
}

// A cancel on a node whose claim lapsed while its steps were still running, so that another
// node runs them now, is refused. It stops this node's steps and leaves the run of the other
// node, its claim and the stored state alone.
func TestCancel_ARunTakenOverByAnotherNodeIsNotCancelled(t *testing.T) {
	ctx := context.Background()
	h := newApprovalHarness(t)
	runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	slow := h.engine(WithExecutionStore(runs))
	other := h.engine(WithExecutionStore(runs), WithApprovalLease(time.Nanosecond))
	_, rec := h.runToGate(slow, gatedWorkflow(500*time.Millisecond), nil)
	h.decide(rec, business.ApprovalStatusApproved)
	run, err := slow.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
	require.NoError(t, err)
	taken, err := other.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
	require.NoError(t, err)

	require.ErrorIs(t, slow.CancelExecution(run.ID), business.ErrApprovalAlreadyDecided)
	awaitDone(t, run)
	got, err := h.store.GetApproval(ctx, rec.TenantID, rec.ApprovalID)
	require.NoError(t, err)
	assert.True(t, got.ResumedAt.IsZero(), "the claim of the other node is open")
	assert.NotEqual(t, StatusCancelled, execStatus(slow, run.ID))
	awaitDone(t, taken)
	assert.Equal(t, StatusCompleted, taken.GetStatus())
	assert.Equal(t, StatusCompleted, execStatus(slow, run.ID), "both nodes answer the same")
}

// A run cancelled while an approval gate is stored stays cancelled and does not wait for the
// approval, which is closed: at its first gate, and at a second one in the steps after an
// approval.
func TestCancel_ARunReachingAGateStaysCancelled(t *testing.T) {
	twoGates := gatedWorkflow(time.Millisecond)
	twoGates.Steps = append(twoGates.Steps, gateStep("second gate", time.Hour), delayStep("last", time.Millisecond))
	for name, tc := range map[string]struct {
		at   int
		step string
	}{"first gate": {1, "s1"}, "second gate": {2, "s3"}} {
		t.Run(name, func(t *testing.T) {
			h := newApprovalHarness(t)
			store := &cancelAtGate{ApprovalStore: h.store, at: tc.at, cancelled: make(chan error, 1)}
			e := h.engine()
			e.approvalStore, store.engine = store, e
			run, err := runEdited(e, tenantCtx(), twoGates, nil)
			require.NoError(t, err)
			awaitDone(t, run)
			if tc.at == 2 {
				first := approvalID(run.ID, "s1")
				require.NoError(t, h.store.DecideApproval(context.Background(), approvalTestTenant, first, business.ApprovalStatusApproved, "alice", "", time.Now()))
				run, err = e.ResumeFromApproval(context.Background(), approvalTestTenant, first)
				require.NoError(t, err)
				awaitDone(t, run)
			}
			require.NoError(t, <-store.cancelled)
			assert.Equal(t, StatusCancelled, run.GetStatus())
			assertApprovalClosed(t, h, run.ID, tc.step)
		})
	}
}

// assertApprovalClosed: the approval of the run at step is closed, no decision is taken on it
// and its checkpoint is gone.
func assertApprovalClosed(t *testing.T, h *approvalHarness, executionID, step string) {
	t.Helper()
	ctx := context.Background()
	rec, err := h.store.GetApproval(ctx, approvalTestTenant, approvalID(executionID, step))
	require.NoError(t, err)
	assert.Equal(t, business.ApprovalStatusCancelled, rec.Status)
	pending, err := h.store.ListPending(ctx, approvalTestTenant)
	require.NoError(t, err)
	assert.Empty(t, pending)
	err = h.store.DecideApproval(ctx, rec.TenantID, rec.ApprovalID, business.ApprovalStatusApproved, "alice", "", time.Now())
	assert.ErrorIs(t, err, business.ErrApprovalAlreadyDecided)
	_, err = h.secrets.GetSecret(ctx, rec.CheckpointRef)
	assert.Error(t, err, "the checkpoint is deleted")
}

// A run cancelled while it waits for an approval does not continue: not on the node that
// held it, not on another node, and not on one that starts later.
func TestCancel_AWaitingRunIsContinuedByNoNode(t *testing.T) {
	t.Parallel()
	h := newApprovalHarness(t)
	runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	first, other := h.engine(WithExecutionStore(runs)), h.engine(WithExecutionStore(runs))
	run, rec := h.runToGate(first, gatedWorkflow(time.Millisecond), nil)
	assert.ErrorIs(t, other.CancelExecution(run.ID), ErrExecutionNotFound, "only the node that holds the run cancels it")

	require.NoError(t, first.CancelExecution(run.ID))
	stored, err := first.storedExecution(context.Background(), approvalTestTenant, run.ID)
	require.NoError(t, err)
	assert.True(t, stored.over, "the stored run says that no node continues it")
	require.NoError(t, first.CancelExecution(run.ID), "a second cancel changes nothing")
	assertApprovalClosed(t, h, run.ID, "s1")
	for name, e := range map[string]*Engine{"first": first, "other": other, "started later": h.engine(WithExecutionStore(runs))} {
		_, err := e.ResumeFromApproval(context.Background(), rec.TenantID, rec.ApprovalID)
		assert.ErrorIs(t, err, business.ErrApprovalNotDecided, name)
		require.NoError(t, e.RecoverApprovals(context.Background()), name)
		assert.Equal(t, StatusCancelled, execStatus(e, run.ID), name)
	}
}

// When the approval cannot be closed the cancel fails and the run still waits: a run is never
// shown as cancelled while a later approval would continue it.
func TestCancel_FailsWhenTheApprovalCannotBeClosed(t *testing.T) {
	h := newApprovalHarness(t)
	e := h.engine()
	run, rec := h.runToGate(e, gatedWorkflow(time.Millisecond), nil)
	e.approvalStore = &cancelRefusingStore{ApprovalStore: h.store}
	require.Error(t, e.CancelExecution(run.ID))
	assert.Equal(t, StatusAwaitingApproval, run.GetStatus())

	// A write that landed although its answer was an error is a cancel.
	lost, _ := h.runToGate(h.engine(), gatedWorkflow(time.Millisecond), nil)
	e.executions[lost.ID] = lost
	e.approvalStore = &cancelRefusingStore{ApprovalStore: h.store, writes: true}
	require.NoError(t, e.CancelExecution(lost.ID))
	assert.Equal(t, StatusCancelled, lost.GetStatus())

	h.decide(rec, business.ApprovalStatusApproved)
	resumed, err := e.ResumeFromApproval(context.Background(), rec.TenantID, rec.ApprovalID)
	require.NoError(t, err)
	awaitDone(t, resumed)
	assert.Equal(t, StatusCompleted, resumed.GetStatus())
}

// cancelRefusingStore is a real approval store that answers an error to a decision on a
// pending approval, after it wrote it when writes is set.
type cancelRefusingStore struct {
	business.ApprovalStore
	writes bool
}

func (s *cancelRefusingStore) DecideApproval(ctx context.Context, tenantID, approvalID, status, principal, justification string, at time.Time) error {
	if s.writes {
		if err := s.ApprovalStore.DecideApproval(ctx, tenantID, approvalID, status, principal, justification, at); err != nil {
			return err
		}
	}
	return errors.New("injected approval store write failure")
}

// failOnce is a real approval store and a real execution store whose next MarkResumed or Get
// fails once.
type failOnce struct {
	business.ApprovalStore
	business.WorkflowExecutionStore
	mark, get bool
}

func (s *failOnce) MarkResumed(ctx context.Context, tenantID, approvalID string, now time.Time) error {
	if s.mark {
		s.mark = false
		return errors.New("injected approval store write failure")
	}
	return s.ApprovalStore.MarkResumed(ctx, tenantID, approvalID, now)
}

func (s *failOnce) Get(ctx context.Context, tenantID, executionID string) (*business.WorkflowExecutionRecord, error) {
	if s.get {
		s.get = false
		return nil, errors.New("injected execution store read failure")
	}
	return s.WorkflowExecutionStore.Get(ctx, tenantID, executionID)
}

// One failed store call while the approval of a cancelled run is refused does not start the
// run: nothing is claimed, and the next recovery refuses it again.
func TestResume_AFailedStoreCallDoesNotStartACancelledRun(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, fails := range map[string]failOnce{"mark": {mark: true}, "read": {get: true}} {
		t.Run(name, func(t *testing.T) {
			h := newApprovalHarness(t)
			store := &fails
			store.ApprovalStore = h.store
			store.WorkflowExecutionStore = openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
			run, rec := h.runToGate(h.engine(WithExecutionStore(store.WorkflowExecutionStore)), gatedWorkflow(time.Millisecond), nil)
			stored, err := store.WorkflowExecutionStore.Get(ctx, approvalTestTenant, run.ID)
			require.NoError(t, err)
			stored.Status = string(StatusCancelled)
			require.NoError(t, store.Save(ctx, stored))
			h.decide(rec, business.ApprovalStatusApproved)

			e := h.engine(WithExecutionStore(store), WithApprovalLease(time.Millisecond))
			e.approvalStore = store
			_, err = e.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
			require.Error(t, err)
			got, err := h.store.GetApproval(ctx, rec.TenantID, rec.ApprovalID)
			require.NoError(t, err)
			assert.Empty(t, got.ResumeClaimedBy)
			assert.True(t, got.ResumedAt.IsZero())

			time.Sleep(5 * time.Millisecond)
			require.NoError(t, e.RecoverApprovals(ctx))
			assert.Equal(t, StatusCancelled, execStatus(e, run.ID))
			got, err = h.store.GetApproval(ctx, rec.TenantID, rec.ApprovalID)
			require.NoError(t, err)
			assert.False(t, got.ResumedAt.IsZero(), "the approval is closed")
		})
	}
}

// Reads do not wait for a cancel that waits for the approval store.
func TestGetExecution_DoesNotWaitForACancel(t *testing.T) {
	t.Parallel()
	h := newApprovalHarness(t)
	e := h.engine(WithExecutionStore(openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))))
	run, _ := h.runToGate(e, gatedWorkflow(time.Millisecond), nil)
	run.gateMu.Lock() // as a cancel holds it over its store calls
	defer run.gateMu.Unlock()
	read := make(chan error, 1)
	go func() {
		_, err := e.GetExecution(context.Background(), approvalTestTenant, run.ID)
		if err == nil {
			_, err = e.ListExecutions(context.Background(), approvalTestTenant)
		}
		read <- err
	}()
	select {
	case err := <-read:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("the read waited for the cancel")
	}
}

// A run that completed or failed is not reported as cancelled.
func TestCancel_AnEndedRunIsNotReportedAsCancelled(t *testing.T) {
	e := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	t.Cleanup(e.Shutdown)
	run, err := runEdited(e, execStoreCtx(executionTestTenant), twoStepWorkflow("wf"), nil)
	require.NoError(t, err)
	awaitDone(t, run)
	assert.ErrorIs(t, e.CancelExecution(run.ID), ErrExecutionEnded)
	assert.Equal(t, StatusCompleted, run.GetStatus())
}

// A run that the stop of its node cut short after the approval is stored as cancelled, as one
// a person cancelled is. Another node still finishes it.
func TestResume_ARunCutShortByAShutdownIsFinishedByAnotherNode(t *testing.T) {
	ctx := context.Background()
	h := newApprovalHarness(t)
	runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	first := h.engine(WithExecutionStore(runs), WithNodeID("node-1"))
	_, rec := h.runToGate(first, gatedWorkflow(500*time.Millisecond), nil)
	h.decide(rec, business.ApprovalStatusApproved)
	resumed, err := first.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
	require.NoError(t, err)
	eventually(t, "the tail runs", func() bool { return resumed.GetStatus() == StatusRunning })
	first.Shutdown()
	awaitDone(t, resumed)
	stored, err := runs.Get(ctx, approvalTestTenant, rec.ExecutionID)
	require.NoError(t, err)
	require.Equal(t, string(StatusCancelled), stored.Status)

	other := h.engine(WithExecutionStore(runs), WithNodeID("node-2"), WithApprovalLease(time.Millisecond))
	time.Sleep(5 * time.Millisecond) // the claim of the first node has lapsed
	require.NoError(t, other.RecoverApprovals(ctx))
	eventually(t, "the other node finishes the run", func() bool { return execStatus(other, rec.ExecutionID) == StatusCompleted })
}

// A decision on an approval that a node of an earlier release left pending when it cancelled
// the run resumes nothing, also a rejection of a gate that continues on failure. The run
// stays cancelled when the approval expires.
func TestResume_ARunCancelledByAnEarlierReleaseStaysCancelled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, decision := range []string{business.ApprovalStatusApproved, business.ApprovalStatusRejected, business.ApprovalStatusExpired} {
		t.Run(decision, func(t *testing.T) {
			h := newApprovalHarness(t)
			runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
			wf := gatedWorkflow(time.Millisecond)
			wf.Steps[1].OnFailure = ActionContinue
			if decision == business.ApprovalStatusExpired {
				wf.Steps[1].Approval.Timeout = time.Millisecond
			}
			run, rec := h.runToGate(h.engine(WithExecutionStore(runs)), wf, nil)
			stored, err := runs.Get(ctx, approvalTestTenant, run.ID)
			require.NoError(t, err)
			stored.Status = string(StatusCancelled)
			require.NoError(t, runs.Save(ctx, stored))

			e := h.engine(WithExecutionStore(runs))
			if decision == business.ApprovalStatusExpired {
				time.Sleep(5 * time.Millisecond)
				require.NoError(t, e.RecoverApprovals(ctx))
			} else {
				h.decide(rec, decision)
				_, err = e.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
				require.ErrorIs(t, err, ErrRunOver)
			}
			assert.Equal(t, StatusCancelled, execStatus(e, run.ID))
			unresumed, err := h.store.ListUnresumed(ctx, time.Now().Add(time.Hour), time.Minute)
			require.NoError(t, err)
			assert.Empty(t, unresumed, "recovery does not try it again")
		})
	}
}

// One failed read of the stored run while its approval expires does not turn a cancelled run
// into a failed one. A run that still waits is failed by the same expiry.
func TestRecover_AnExpiredApprovalKeepsACancelledRun(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, tc := range map[string]struct {
		readFails bool
		stored    ExecutionStatus
		want      ExecutionStatus
	}{
		"cancelled":                   {stored: StatusCancelled, want: StatusCancelled},
		"cancelled, one read fails":   {stored: StatusCancelled, want: StatusCancelled, readFails: true},
		"waiting for a late decision": {stored: StatusAwaitingApproval, want: StatusFailed},
		"waiting, one read fails":     {stored: StatusAwaitingApproval, want: StatusFailed, readFails: true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newApprovalHarness(t)
			runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
			wf := gatedWorkflow(time.Millisecond)
			wf.Steps[1].Approval.Timeout = time.Millisecond
			run, rec := h.runToGate(h.engine(WithExecutionStore(runs)), wf, nil)
			stored, err := runs.Get(ctx, approvalTestTenant, run.ID)
			require.NoError(t, err)
			stored.Status = string(tc.stored)
			require.NoError(t, runs.Save(ctx, stored))
			time.Sleep(5 * time.Millisecond)

			store := &failOnce{WorkflowExecutionStore: runs, get: tc.readFails}
			require.NoError(t, h.engine(WithExecutionStore(store)).RecoverApprovals(ctx))

			require.False(t, store.get, "the read failed")
			stored, err = runs.Get(ctx, approvalTestTenant, run.ID)
			require.NoError(t, err)
			assert.Equal(t, string(tc.want), stored.Status)
			got, err := h.store.GetApproval(ctx, rec.TenantID, rec.ApprovalID)
			require.NoError(t, err)
			assert.Equal(t, business.ApprovalStatusExpired, got.Status)
		})
	}
}

// A run that a shutdown cut short after its approval, and whose checkpoint is lost, is failed
// with the reason: nobody cancelled it, and no node can finish it.
func TestRecover_ACutShortRunWithoutItsCheckpointIsFailed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newApprovalHarness(t)
	runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	run, rec := h.runToGate(h.engine(WithExecutionStore(runs)), gatedWorkflow(time.Millisecond), nil)
	h.decide(rec, business.ApprovalStatusApproved)
	require.NoError(t, h.store.ClaimResume(ctx, rec.TenantID, rec.ApprovalID, "node-1", time.Now().Add(-time.Hour), time.Minute))
	stored, err := runs.Get(ctx, approvalTestTenant, run.ID)
	require.NoError(t, err)
	stored.Status = string(StatusCancelled)
	require.NoError(t, runs.Save(ctx, stored))
	require.NoError(t, h.secrets.DeleteSecret(ctx, rec.CheckpointRef))

	require.NoError(t, h.engine(WithExecutionStore(runs)).RecoverApprovals(ctx))
	stored, err = runs.Get(ctx, approvalTestTenant, run.ID)
	require.NoError(t, err)
	assert.Equal(t, string(StatusFailed), stored.Status)
}

// The automation run of a grant ends with the approval of a run that an earlier release
// cancelled, whether the approval is decided or expires.
func TestResume_ARunCancelledEarlierEndsItsGrantBinding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, expires := range []bool{false, true} {
		t.Run(fmt.Sprintf("expires=%t", expires), func(t *testing.T) {
			h := newApprovalHarness(t)
			runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
			wf := gatedWorkflow(time.Millisecond)
			if expires {
				wf.Steps[1].Approval.Timeout = time.Millisecond
			}
			run, rec := h.runToGate(h.engine(WithExecutionStore(runs)), wf, nil)
			stored, err := runs.Get(ctx, approvalTestTenant, run.ID)
			require.NoError(t, err)
			stored.Status = string(StatusCancelled)
			require.NoError(t, runs.Save(ctx, stored))
			secret, err := h.secrets.GetSecret(ctx, rec.CheckpointRef)
			require.NoError(t, err)
			var cp approvalCheckpoint
			require.NoError(t, json.Unmarshal([]byte(secret.Value), &cp))
			cp.Restricted = &RestrictedRun{}
			value, err := json.Marshal(cp)
			require.NoError(t, err)
			require.NoError(t, h.secrets.StoreSecret(ctx, &secretsif.SecretRequest{
				Key: rec.CheckpointRef, Value: string(value), TenantID: secret.TenantID, CreatedBy: secret.CreatedBy, Metadata: secret.Metadata,
			}))

			ended := 0
			e := h.engine(WithExecutionStore(runs), WithRunBindingEnd(func(context.Context, RestrictedRun) { ended++ }))
			if expires {
				time.Sleep(5 * time.Millisecond)
			} else {
				h.decide(rec, business.ApprovalStatusApproved)
			}
			require.NoError(t, e.RecoverApprovals(ctx))
			assert.Equal(t, 1, ended)
			assert.Equal(t, StatusCancelled, execStatus(e, run.ID))
		})
	}
}

// A run that another node continues is that node's: the node it waited on answers its stored
// state and does not cancel it.
func TestCancel_ARunContinuedOnAnotherNodeIsNotCancelledHere(t *testing.T) {
	h := newApprovalHarness(t)
	runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	first, other := h.engine(WithExecutionStore(runs)), h.engine(WithExecutionStore(runs))
	run, rec := h.runToGate(first, gatedWorkflow(100*time.Millisecond), nil)
	h.decide(rec, business.ApprovalStatusApproved)
	resumed, err := other.ResumeFromApproval(context.Background(), rec.TenantID, rec.ApprovalID)
	require.NoError(t, err)

	assert.ErrorIs(t, first.CancelExecution(run.ID), business.ErrApprovalAlreadyDecided)
	awaitDone(t, resumed)
	assert.Equal(t, StatusCompleted, resumed.GetStatus())
	assert.Equal(t, StatusCompleted, execStatus(first, run.ID))
	listed, err := first.ListExecutions(context.Background(), approvalTestTenant)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, StatusCompleted, listed[0].Status)
}

// A run cancelled after its approval is not finished by another node, also when its own node
// stops before the run got to its end: here only the cancel can end the claim. The other
// side is TestApproval_KilledResumeIsReclaimedAndCompletesOnce: a run that only a stop of its
// node ended is finished by another node.
func TestCancel_AnApprovedRunIsNotFinishedByAnotherNode(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newApprovalHarness(t)
	first := h.engine()
	run, rec := h.runToGate(first, gatedWorkflow(time.Millisecond), nil)
	h.decide(rec, business.ApprovalStatusApproved)
	require.NoError(t, h.store.ClaimResume(ctx, rec.TenantID, rec.ApprovalID, "node-1", time.Now(), time.Minute))
	tail := &WorkflowExecution{ID: run.ID, TenantID: rec.TenantID, Status: StatusRunning, Done: make(chan struct{})}
	tail.Cancel = func() {
		assert.Equal(t, StatusCancelled, tail.GetStatus(), "a step that is interrupted now cannot complete the run")
	}
	tail.gates = []*approvalGate{{approval: rec, resumed: true}}
	first.mutex.Lock()
	first.executions[run.ID] = tail
	first.mutex.Unlock()

	first.approvalStore = &markResumedFailingStore{ApprovalStore: h.store, failures: math.MaxInt32}
	require.Error(t, first.CancelExecution(run.ID), "the claim could not be ended: the caller is told")
	assert.Equal(t, StatusCancelled, tail.GetStatus(), "the run is stopped all the same")
	first.approvalStore = h.store
	require.NoError(t, first.CancelExecution(run.ID), "a second cancel ends the claim")
	unresumed, err := h.store.ListUnresumed(ctx, time.Now().Add(time.Hour), time.Minute)
	require.NoError(t, err)
	assert.Empty(t, unresumed)
	first.Shutdown()
	assert.True(t, first.tailIsDone(tail), "the shutdown that follows does not reopen it")
	for _, status := range []ExecutionStatus{StatusCompleted, StatusAwaitingApproval, StatusCancelled, StatusFailed} {
		assert.False(t, first.tailIsDone(&WorkflowExecution{Status: status}), "a shutdown can have cut short a run that is %s", status)
	}
}

// tailStore is a real approval store whose MarkResumed fails while down is set.
type tailStore struct {
	business.ApprovalStore
	down atomic.Bool
}

func (s *tailStore) MarkResumed(ctx context.Context, tenantID, approvalID string, now time.Time) error {
	if s.down.Load() {
		return errors.New("injected approval store outage")
	}
	return s.ApprovalStore.MarkResumed(ctx, tenantID, approvalID, now)
}

// A run that ended on a node that stays up is not run again after an outage of the approval
// store that outlasts the end of the run and the lease of its claim. Nobody has to cancel it
// again: the recovery of the node ends the claim when the store works.
func TestRecover_AnOutageAtTheEndOfAResumedRunDoesNotRepeatIt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, end := range []ExecutionStatus{StatusCancelled, StatusCompleted} {
		t.Run(string(end), func(t *testing.T) {
			h := newApprovalHarness(t)
			store := &tailStore{ApprovalStore: h.store}
			runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
			e := h.engine(WithExecutionStore(runs), WithApprovalLease(time.Millisecond))
			e.approvalStore, e.claimEndWindow = store, 20*time.Millisecond
			tail := time.Millisecond
			if end == StatusCancelled {
				tail = time.Minute
			}
			_, rec := h.runToGate(e, gatedWorkflow(tail), nil)
			h.decide(rec, business.ApprovalStatusApproved)
			store.down.Store(true)
			run, err := e.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
			require.NoError(t, err)
			if end == StatusCancelled {
				eventually(t, "the tail runs", func() bool { return run.GetStatus() == StatusRunning })
				require.Error(t, e.CancelExecution(run.ID), "the caller is told that the approval is still open")
			}
			awaitDone(t, run)
			require.Equal(t, end, run.GetStatus())
			eventually(t, "the end of the run gives up", func() bool {
				e.mutex.RLock()
				defer e.mutex.RUnlock()
				return len(e.resuming) == 0
			})

			require.Error(t, e.RecoverApprovals(ctx), "the store is still down")
			unresumed, err := h.store.ListUnresumed(ctx, time.Now().Add(time.Hour), time.Minute)
			require.NoError(t, err)
			require.Len(t, unresumed, 1, "the claim has lapsed and is open")
			assert.Same(t, run, heldExecution(e, run.ID), "the run is not started again")

			store.down.Store(false)
			require.NoError(t, e.RecoverApprovals(ctx))
			assert.Same(t, run, heldExecution(e, run.ID), "the run is not started again")
			assert.Equal(t, end, execStatus(e, run.ID))
			unresumed, err = h.store.ListUnresumed(ctx, time.Now().Add(time.Hour), time.Minute)
			require.NoError(t, err)
			assert.Empty(t, unresumed, "no other node resumes it")
			_, err = h.secrets.GetSecret(ctx, rec.CheckpointRef)
			assert.Error(t, err, "the checkpoint is deleted")
		})
	}
}

// A cancel whose approval could not be closed holds after a restart: the stored run says that a
// cancel ended it. The node that starts later closes the approval and runs no step.
func TestResume_ACancelledRunWithAnOpenClaimIsNotResumedAfterARestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newApprovalHarness(t)
	store := &tailStore{ApprovalStore: h.store}
	runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	first := h.engine(WithExecutionStore(runs))
	first.approvalStore, first.claimEndWindow = store, 20*time.Millisecond
	_, rec := h.runToGate(first, gatedWorkflow(time.Minute), nil)
	h.decide(rec, business.ApprovalStatusApproved)
	run, err := first.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
	require.NoError(t, err)
	eventually(t, "the tail runs", func() bool { return run.GetStatus() == StatusRunning })
	store.down.Store(true)
	require.ErrorContains(t, first.CancelExecution(run.ID), "the run was stopped")
	awaitDone(t, run)
	first.Shutdown()

	later := h.engine(WithExecutionStore(runs), WithApprovalLease(time.Millisecond))
	time.Sleep(5 * time.Millisecond) // the claim of the first engine has lapsed
	unresumed, err := h.store.ListUnresumed(ctx, time.Now(), time.Millisecond)
	require.NoError(t, err)
	require.Len(t, unresumed, 1, "the claim is open")
	require.NoError(t, later.RecoverApprovals(ctx))
	assert.Nil(t, heldExecution(later, run.ID), "the run is not started")
	assert.Equal(t, StatusCancelled, execStatus(later, run.ID))
	unresumed, err = h.store.ListUnresumed(ctx, time.Now().Add(time.Hour), time.Minute)
	require.NoError(t, err)
	assert.Empty(t, unresumed, "the approval is closed")
}

// A resumed run that completed, or failed, while its approval could not be marked is not run
// again after a restart: the stored run says that it is over.
func TestResume_AnEndedRunWithAnOpenClaimIsNotRepeatedAfterARestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for decision, want := range map[string]ExecutionStatus{
		business.ApprovalStatusApproved: StatusCompleted,
		business.ApprovalStatusRejected: StatusFailed,
	} {
		t.Run(string(want), func(t *testing.T) {
			h := newApprovalHarness(t)
			store := &tailStore{ApprovalStore: h.store}
			runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
			first := h.engine(WithExecutionStore(runs))
			first.approvalStore, first.claimEndWindow = store, 20*time.Millisecond
			_, rec := h.runToGate(first, gatedWorkflow(time.Millisecond), nil)
			h.decide(rec, decision)
			store.down.Store(true)
			run, err := first.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
			require.NoError(t, err)
			awaitDone(t, run)
			first.Shutdown()

			later := h.engine(WithExecutionStore(runs), WithApprovalLease(time.Millisecond))
			time.Sleep(5 * time.Millisecond) // the claim of the first engine has lapsed
			assertOpenClaims(t, h, 1)
			require.NoError(t, later.RecoverApprovals(ctx))
			assert.Nil(t, heldExecution(later, run.ID), "the run is not started")
			assert.Equal(t, want, execStatus(later, run.ID))
			assertOpenClaims(t, h, 0)
		})
	}
}

// assertOpenClaims: that many decided approvals would be resumed once every claim has lapsed.
func assertOpenClaims(t *testing.T, h *approvalHarness, want int) {
	t.Helper()
	unresumed, err := h.store.ListUnresumed(context.Background(), time.Now().Add(time.Hour), time.Minute)
	require.NoError(t, err)
	assert.Len(t, unresumed, want)
}

// twoGateWorkflow is a gate, a step, a second gate and a last step that takes tail.
func twoGateWorkflow(tail time.Duration) Workflow {
	wf := gatedWorkflow(time.Millisecond)
	wf.Steps = append(wf.Steps, gateStep("second gate", time.Hour), delayStep("last", tail))
	return wf
}

// atSecondGate runs wf on e to its second gate while the approval of the first one cannot be
// marked, and stops e. It returns both approvals. The claim of the first one is open.
func atSecondGate(t *testing.T, h *approvalHarness, e *Engine, wf Workflow) (first, second *business.WorkflowApproval) {
	t.Helper()
	ctx := context.Background()
	store := &tailStore{ApprovalStore: h.store}
	e.approvalStore, e.claimEndWindow = store, 20*time.Millisecond
	_, first = h.runToGate(e, wf, nil)
	h.decide(first, business.ApprovalStatusApproved)
	store.down.Store(true)
	run, err := e.ResumeFromApproval(ctx, first.TenantID, first.ApprovalID)
	require.NoError(t, err)
	awaitDone(t, run)
	require.Equal(t, StatusAwaitingApproval, run.GetStatus())
	second, err = h.store.GetApproval(ctx, first.TenantID, approvalID(run.ID, "s3"))
	require.NoError(t, err)
	return first, second
}

// A node that takes over the lapsed claim of the first gate leaves a run alone that got to its
// second gate: while it waits there, and while the steps after that gate run on another node.
func TestRecover_ALapsedClaimLeavesARunAtALaterGateAlone(t *testing.T) {
	ctx := context.Background()
	for name, continued := range map[string]bool{"waits": false, "runs after the second gate": true} {
		t.Run(name, func(t *testing.T) {
			h := newApprovalHarness(t)
			runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
			stopped := h.engine(WithExecutionStore(runs))
			first, second := atSecondGate(t, h, stopped, twoGateWorkflow(300*time.Millisecond))
			stopped.Shutdown()

			node := h.engine(WithExecutionStore(runs))
			if continued {
				h.decide(second, business.ApprovalStatusApproved)
				_, err := node.ResumeFromApproval(ctx, second.TenantID, second.ApprovalID)
				require.NoError(t, err)
			}
			later := h.engine(WithExecutionStore(runs), WithApprovalLease(time.Nanosecond))
			_, err := later.ResumeFromApproval(ctx, first.TenantID, first.ApprovalID)
			require.ErrorIs(t, err, business.ErrApprovalAlreadyClaimed)
			assert.Nil(t, heldExecution(later, first.ExecutionID), "the run is not started")
			got, err := h.store.GetApproval(ctx, first.TenantID, first.ApprovalID)
			require.NoError(t, err)
			assert.False(t, got.ResumedAt.IsZero(), "the first approval is closed")

			if !continued {
				assert.Equal(t, StatusAwaitingApproval, execStatus(later, first.ExecutionID))
				h.decide(second, business.ApprovalStatusApproved)
				_, err := node.ResumeFromApproval(ctx, second.TenantID, second.ApprovalID)
				require.NoError(t, err, "the second gate still has its checkpoint")
			}
			eventually(t, "the run completes", func() bool { return execStatus(node, first.ExecutionID) == StatusCompleted })
		})
	}
}

// A run that ended at its second gate, by a cancel, a rejection or an expiry, is not continued
// from the open claim of its first gate after a restart.
func TestRecover_ALapsedClaimDoesNotReopenARunThatEndedAtALaterGate(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, want := range map[string]ExecutionStatus{"cancelled": StatusCancelled, "rejected": StatusFailed, "expired": StatusFailed} {
		t.Run(name, func(t *testing.T) {
			h := newApprovalHarness(t)
			runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
			node := h.engine(WithExecutionStore(runs))
			wf := twoGateWorkflow(time.Millisecond)
			if name == "expired" {
				wf.Steps[3].Approval.Timeout = time.Millisecond
			}
			first, second := atSecondGate(t, h, node, wf)
			switch name {
			case "cancelled":
				require.ErrorContains(t, node.CancelExecution(first.ExecutionID), "the run still waits")
				require.Equal(t, StatusAwaitingApproval, execStatus(node, first.ExecutionID))
				node.approvalStore, node.claimEndWindow = h.store, approvalStoreTimeout
				require.NoError(t, node.CancelExecution(first.ExecutionID))
				assertApprovalClosed(t, h, first.ExecutionID, "s3")
				assertOpenClaims(t, h, 0)
			case "rejected":
				h.decide(second, business.ApprovalStatusRejected)
				require.NoError(t, h.engine(WithExecutionStore(runs)).RecoverApprovals(ctx))
			case "expired":
				time.Sleep(5 * time.Millisecond)
				require.NoError(t, h.engine(WithExecutionStore(runs)).RecoverApprovals(ctx))
			}
			node.Shutdown()

			later := h.engine(WithExecutionStore(runs), WithApprovalLease(time.Nanosecond))
			require.NoError(t, later.RecoverApprovals(ctx))
			assert.Nil(t, heldExecution(later, first.ExecutionID), "the run is not started")
			assert.Equal(t, want, execStatus(later, first.ExecutionID))
			assertOpenClaims(t, h, 0)
		})
	}
}

// secretsDown is a real secrets store whose next GetSecret fails once.
type secretsDown struct {
	secretsif.SecretStore
	failed atomic.Bool
}

func (s *secretsDown) GetSecret(ctx context.Context, key string) (*secretsif.Secret, error) {
	if s.failed.CompareAndSwap(false, true) {
		return nil, errors.New("injected secrets outage")
	}
	return s.SecretStore.GetSecret(ctx, key)
}

// One failed read of the checkpoint by a node that takes over the lapsed claim of the first
// gate does not fail a run that waits at its second gate.
func TestRecover_AFailedCheckpointReadLeavesARunAtALaterGateAlone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newApprovalHarness(t)
	runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	stopped := h.engine(WithExecutionStore(runs))
	first, _ := atSecondGate(t, h, stopped, twoGateWorkflow(time.Millisecond))
	stopped.Shutdown()

	later := h.engine(WithExecutionStore(runs), WithApprovalLease(time.Nanosecond))
	later.secrets = &secretsDown{SecretStore: h.secrets}
	require.NoError(t, later.RecoverApprovals(ctx))
	assert.Equal(t, StatusAwaitingApproval, execStatus(later, first.ExecutionID))
	assertOpenClaims(t, h, 1)
	require.NoError(t, later.RecoverApprovals(ctx))
	assert.Equal(t, StatusAwaitingApproval, execStatus(later, first.ExecutionID))
	assertOpenClaims(t, h, 0)
}

// The node a run first waited on fails it when its second approval expires. The steps that
// another node ran in between stay in the history.
func TestRecover_AnExpiryKeepsTheStepsAnotherNodeRan(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newApprovalHarness(t)
	runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	first, other := h.engine(WithExecutionStore(runs)), h.engine(WithExecutionStore(runs))
	permitEveryStep(other)
	wf := twoGateWorkflow(time.Millisecond)
	wf.Steps[3].Approval.Timeout = time.Millisecond
	_, rec := h.runToGate(first, wf, nil)
	h.decide(rec, business.ApprovalStatusApproved)
	run, err := other.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
	require.NoError(t, err)
	awaitDone(t, run)
	require.Equal(t, StatusAwaitingApproval, run.GetStatus())
	time.Sleep(5 * time.Millisecond)

	require.NoError(t, first.RecoverApprovals(ctx))
	stored, err := first.storedExecution(ctx, approvalTestTenant, run.ID)
	require.NoError(t, err)
	assert.Equal(t, StatusFailed, stored.Status)
	assert.Equal(t, "s3", stored.CurrentStep)
	assert.Equal(t, StatusCompleted, stored.StepResults["s2"].Status, "the step between the gates")
}

// tenantSecrets is a real secret store that takes the tenant apart from the name. It lists the
// names it was asked for.
type tenantSecrets struct {
	secretsif.SecretStore
	names []string
}

func (s *tenantSecrets) GetTenantSecret(ctx context.Context, _, name string) (*secretsif.Secret, error) {
	s.names = append(s.names, name)
	return s.GetSecret(ctx, name)
}

func (s *tenantSecrets) DeleteTenantSecret(ctx context.Context, _, name string) error {
	s.names = append(s.names, name)
	return s.DeleteSecret(ctx, name)
}

// An approval that an earlier release stored keeps its reference: the run is resumed from it.
func TestResume_ReadsTheCheckpointReferenceOfAnEarlierRelease(t *testing.T) {
	ctx := context.Background()
	h := newApprovalHarness(t)
	old := h.engine()
	_, rec := h.runToGate(old, gatedWorkflow(time.Millisecond), nil)
	secret, err := h.secrets.GetSecret(ctx, rec.CheckpointRef)
	require.NoError(t, err)
	ref := rec.TenantID + "/workflow-approvals/" + rec.ApprovalID + "/checkpoint"
	require.NoError(t, h.secrets.StoreSecret(ctx, &secretsif.SecretRequest{Key: ref, Value: secret.Value, TenantID: rec.TenantID, CreatedBy: "test"}))
	rec.CheckpointRef = ref

	e := h.engine()
	store := &tenantSecrets{SecretStore: h.secrets}
	e.secrets = store
	cp, err := e.loadCheckpoint(ctx, rec)
	require.NoError(t, err)
	assert.Equal(t, "s1", cp.GateStepID)
	e.deleteCheckpoint(rec)
	_, err = h.secrets.GetSecret(ctx, ref)
	require.Error(t, err)
	assert.Empty(t, store.names, "the reference is taken as it is")
}

// createLost is a real approval store that answers an error to a CreateApproval it wrote.
type createLost struct{ business.ApprovalStore }

func (s createLost) CreateApproval(ctx context.Context, rec *business.WorkflowApproval) error {
	if err := s.ApprovalStore.CreateApproval(ctx, rec); err != nil {
		return err
	}
	return errors.New("injected lost answer")
}

// The approval of a run that failed while it stored its gate can be there all the same. A
// decision on it resumes nothing, also after a restart.
func TestResume_TheApprovalOfARunThatFailedAtItsGateStartsNothing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newApprovalHarness(t)
	runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	first := h.engine(WithExecutionStore(runs))
	first.approvalStore = createLost{h.store}
	run, err := runEdited(first, tenantCtx(), gatedWorkflow(time.Millisecond), nil)
	require.NoError(t, err)
	awaitDone(t, run)
	require.Equal(t, StatusFailed, run.GetStatus())
	first.Shutdown()

	later := h.engine(WithExecutionStore(runs))
	id := approvalID(run.ID, "s1")
	require.NoError(t, h.store.DecideApproval(ctx, approvalTestTenant, id, business.ApprovalStatusApproved, "alice", "", time.Now()))
	_, err = later.ResumeFromApproval(ctx, approvalTestTenant, id)
	require.ErrorIs(t, err, ErrRunOver)
	assert.Equal(t, StatusFailed, execStatus(later, run.ID))
	assertOpenClaims(t, h, 0)
}

// decideDownStore is a real approval store whose DecideApproval fails while down is set.
type decideDownStore struct {
	business.ApprovalStore
	down atomic.Bool
}

func (s *decideDownStore) DecideApproval(ctx context.Context, tenantID, approvalID, status, principal, justification string, at time.Time) error {
	if s.down.Load() {
		return errors.New("injected approval store outage")
	}
	return s.ApprovalStore.DecideApproval(ctx, tenantID, approvalID, status, principal, justification, at)
}

// A run cancelled while it stores its gate is stopped also when that approval cannot be closed.
// The approval stays in the list then, and neither a decision on it nor its expiry changes the
// run, on this node and after a restart.
func TestCancel_AnApprovalLeftOpenByACancelStartsNothing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, end := range []string{business.ApprovalStatusApproved, business.ApprovalStatusExpired} {
		for _, restart := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, restart=%t", end, restart), func(t *testing.T) {
				h := newApprovalHarness(t)
				runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
				down := &decideDownStore{ApprovalStore: h.store}
				down.down.Store(true)
				store := &cancelAtGate{ApprovalStore: down, at: 1, cancelled: make(chan error, 1)}
				e := h.engine(WithExecutionStore(runs))
				e.approvalStore, store.engine = store, e
				wf := gatedWorkflow(time.Millisecond)
				if end == business.ApprovalStatusExpired {
					wf.Steps[1].Approval.Timeout = time.Millisecond
				}
				run, err := runEdited(e, tenantCtx(), wf, nil)
				require.NoError(t, err)
				awaitDone(t, run)
				require.Error(t, <-store.cancelled, "the caller is told that the approval is still open")
				require.Equal(t, StatusCancelled, run.GetStatus())
				down.down.Store(false)
				if restart {
					e.Shutdown()
					e = h.engine(WithExecutionStore(runs))
				}

				id := approvalID(run.ID, "s1")
				if end == business.ApprovalStatusExpired {
					time.Sleep(5 * time.Millisecond)
					require.NoError(t, e.RecoverApprovals(ctx))
				} else {
					require.NoError(t, h.store.DecideApproval(ctx, approvalTestTenant, id, end, "alice", "", time.Now()))
					_, err = e.ResumeFromApproval(ctx, approvalTestTenant, id)
					require.ErrorIs(t, err, ErrRunOver)
				}
				assert.Equal(t, StatusCancelled, execStatus(e, run.ID))
				assertOpenClaims(t, h, 0)
				_, err = h.secrets.GetSecret(ctx, checkpointKey(approvalTestTenant, id))
				assert.Error(t, err, "the checkpoint is deleted")
			})
		}
	}
}

// saveDownStore is a real execution store whose Save fails while down is set.
type saveDownStore struct {
	business.WorkflowExecutionStore
	down atomic.Bool
}

func (s *saveDownStore) Save(ctx context.Context, rec *business.WorkflowExecutionRecord) error {
	if s.down.Load() {
		return errors.New("injected execution store outage")
	}
	return s.WorkflowExecutionStore.Save(ctx, rec)
}

// A cancel whose run could not be stored holds after a restart: at the gate its approval is
// closed, and after the approval its claim has ended.
func TestCancel_ARunThatCouldNotBeStoredIsNotResumed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, resumed := range []bool{false, true} {
		t.Run(fmt.Sprintf("resumed=%t", resumed), func(t *testing.T) {
			h := newApprovalHarness(t)
			runs := &saveDownStore{WorkflowExecutionStore: openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))}
			first := h.engine(WithExecutionStore(runs))
			_, rec := h.runToGate(first, gatedWorkflow(time.Minute), nil)
			if resumed {
				h.decide(rec, business.ApprovalStatusApproved)
				run, err := first.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
				require.NoError(t, err)
				eventually(t, "the tail runs", func() bool { return run.GetStatus() == StatusRunning })
			}
			runs.down.Store(true)
			require.NoError(t, first.CancelExecution(rec.ExecutionID))
			first.Shutdown()
			runs.down.Store(false)

			later := h.engine(WithExecutionStore(runs), WithApprovalLease(time.Nanosecond))
			require.NoError(t, later.RecoverApprovals(ctx))
			assert.Nil(t, heldExecution(later, rec.ExecutionID), "the run is not started")
			if !resumed {
				err := h.store.DecideApproval(ctx, rec.TenantID, rec.ApprovalID, business.ApprovalStatusApproved, "alice", "", time.Now())
				assert.ErrorIs(t, err, business.ErrApprovalAlreadyDecided)
			}
			assertOpenClaims(t, h, 0)
		})
	}
}

// claimDownStore is a real approval store whose next ClaimResume fails once.
type claimDownStore struct {
	business.ApprovalStore
	failed atomic.Bool
}

func (s *claimDownStore) ClaimResume(ctx context.Context, tenantID, approvalID, node string, now time.Time, lease time.Duration) error {
	if s.failed.CompareAndSwap(false, true) {
		return errors.New("injected approval store write failure")
	}
	return s.ApprovalStore.ClaimResume(ctx, tenantID, approvalID, node, now, lease)
}

// A decision whose claim, or whose read of the run before it, fails is not lost: the next recovery resumes the run.
func TestResume_AFailedClaimIsMadeByTheNextRecovery(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, fails := range []string{"claim", "read"} {
		t.Run(fails, func(t *testing.T) {
			h := newApprovalHarness(t)
			runs := &failOnce{WorkflowExecutionStore: openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))}
			e := h.engine(WithExecutionStore(runs))
			_, rec := h.runToGate(e, gatedWorkflow(time.Millisecond), nil)
			h.decide(rec, business.ApprovalStatusApproved)
			if runs.get = fails == "read"; !runs.get {
				e.approvalStore = &claimDownStore{ApprovalStore: h.store}
			}
			_, err := e.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
			require.ErrorContains(t, err, "injected")
			assert.Equal(t, StatusAwaitingApproval, execStatus(e, rec.ExecutionID))
			require.NoError(t, e.RecoverApprovals(ctx))
			eventually(t, "the run completes", func() bool { return execStatus(e, rec.ExecutionID) == StatusCompleted })
		})
	}
}

// A cancel of a run that waits at its second gate, when the approval of the first one cannot
// be closed, says that the run still waits.
func TestCancel_AFailureAtASecondGateSaysThatTheRunWaits(t *testing.T) {
	h := newApprovalHarness(t)
	e := h.engine()
	e.approvalStore, e.claimEndWindow = &markResumedFailingStore{ApprovalStore: h.store, failures: math.MaxInt32}, 20*time.Millisecond
	run := &WorkflowExecution{ID: "run", TenantID: approvalTestTenant, Status: StatusAwaitingApproval, Cancel: func() {}}
	run.gates = []*approvalGate{{approval: &business.WorkflowApproval{TenantID: approvalTestTenant, ApprovalID: "first"}, resumed: true}}
	e.executions[run.ID] = run
	require.ErrorContains(t, e.CancelExecution(run.ID), "the run still waits")
	assert.Equal(t, StatusAwaitingApproval, run.GetStatus())
}

// The steps after the first gate are over when the run waits at the second one. An outage of
// the approval store at that moment does not run them again, also not after the run ended.
func TestRecover_AnOutageAtASecondGateDoesNotRepeatTheStepsBeforeIt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newApprovalHarness(t)
	store := &tailStore{ApprovalStore: h.store}
	e := h.engine(WithExecutionStore(openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))), WithApprovalLease(time.Millisecond))
	e.approvalStore, e.claimEndWindow = store, 20*time.Millisecond
	wf := gatedWorkflow(time.Millisecond)
	second := wf.Steps[1]
	second.ID, second.Name = "", "second-gate"
	last := wf.Steps[2]
	last.ID, last.Name = "", "last"
	wf.Steps = append(wf.Steps, second, last)
	_, rec := h.runToGate(e, wf, nil)
	h.decide(rec, business.ApprovalStatusApproved)
	store.down.Store(true)
	run, err := e.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
	require.NoError(t, err)
	awaitDone(t, run)
	require.Equal(t, StatusAwaitingApproval, run.GetStatus())
	store.down.Store(false)

	pending, err := h.store.ListPending(ctx, approvalTestTenant)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	h.decide(pending[0], business.ApprovalStatusApproved)
	done, err := e.ResumeFromApproval(ctx, rec.TenantID, pending[0].ApprovalID)
	require.NoError(t, err)
	awaitDone(t, done)
	require.Equal(t, StatusCompleted, done.GetStatus())

	_, err = e.ResumeFromApproval(ctx, rec.TenantID, rec.ApprovalID)
	require.ErrorIs(t, err, business.ErrApprovalAlreadyClaimed, "the lapsed claim of the first gate is not taken again")
	require.NoError(t, e.RecoverApprovals(ctx))
	assert.Same(t, done, heldExecution(e, run.ID), "the run is not started again")
	assert.Equal(t, StatusCompleted, execStatus(e, run.ID))
	unresumed, err := h.store.ListUnresumed(ctx, time.Now().Add(time.Hour), time.Minute)
	require.NoError(t, err)
	assert.Empty(t, unresumed, "no other node resumes it")
}

// A step that panics fails the run and ends it like any other failure: what the caller does at
// the end of the run, such as ending the claim of its approval, is done once.
func TestRunWorkflowSteps_APanicEndsTheRun(t *testing.T) {
	h := newApprovalHarness(t)
	e := h.engine()
	run := &WorkflowExecution{ID: "run", TenantID: approvalTestTenant, Status: StatusPending, Done: make(chan struct{})}
	ended := 0
	// The run has no context, which the first step needs.
	e.runWorkflowSteps(run, Workflow{Name: "wf"}, []Step{delayStep("s", time.Millisecond)}, func() { ended++ })
	assert.Equal(t, StatusFailed, run.GetStatus())
	assert.Contains(t, run.GetError(), "workflow panicked")
	assert.Equal(t, 1, ended)
}

func heldExecution(e *Engine, id string) *WorkflowExecution {
	e.mutex.RLock()
	defer e.mutex.RUnlock()
	return e.executions[id]
}

// A run that waits here is answered from this node's copy while its approval is pending, also
// when the store missed the last state of the run.
func TestGetExecution_AWaitingRunIsAnsweredFromItsNode(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newApprovalHarness(t)
	runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	e := h.engine(WithExecutionStore(runs))
	run, _ := h.runToGate(e, gatedWorkflow(time.Millisecond), nil)
	stored, err := runs.Get(ctx, approvalTestTenant, run.ID)
	require.NoError(t, err)
	stored.Status = string(StatusRunning)
	require.NoError(t, runs.Save(ctx, stored))

	assert.Equal(t, StatusAwaitingApproval, execStatus(e, run.ID))
	listed, err := e.ListExecutions(ctx, approvalTestTenant)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, StatusAwaitingApproval, listed[0].Status)
}

// A cancel or an expiry of a waiting run ends the binding of the grant that started it. A run
// that another run called leaves the binding to that run.
func TestCancel_AWaitingRunEndsItsOwnGrantBinding(t *testing.T) {
	for name, tc := range map[string]struct{ called, expires bool }{
		"cancel, started by the grant":  {},
		"cancel, called by another run": {called: true},
		"expiry, started by the grant":  {expires: true},
		"expiry, called by another run": {called: true, expires: true},
	} {
		t.Run(name, func(t *testing.T) {
			h := newApprovalHarness(t)
			ended := 0
			e := h.engine(WithRunBindingEnd(func(context.Context, RestrictedRun) { ended++ }))
			wf := gatedWorkflow(time.Millisecond)
			if tc.expires {
				wf.Steps[1].Approval.Timeout = time.Millisecond
			}
			run, _ := h.runToGate(e, wf, nil)
			run.Restricted, run.noScripts = &RestrictedRun{}, tc.called
			if tc.expires {
				time.Sleep(5 * time.Millisecond)
				require.NoError(t, e.RecoverApprovals(context.Background()))
			} else {
				require.NoError(t, e.CancelExecution(run.ID))
			}
			want := 1
			if tc.called {
				want = 0
			}
			assert.Equal(t, want, ended)
		})
	}
}

// An execution that has ended keeps its status whatever is set later.
func TestSetStatus_KeepsTheStatusOfAnEndedRun(t *testing.T) {
	for _, ended := range []ExecutionStatus{StatusCompleted, StatusFailed, StatusCancelled} {
		run := &WorkflowExecution{Status: StatusPending}
		assert.True(t, run.SetStatus(StatusRunning))
		assert.True(t, run.Finish(ended, time.Now(), "", nil))
		for _, later := range []ExecutionStatus{StatusRunning, StatusPaused, StatusAwaitingApproval} {
			assert.False(t, run.SetStatus(later), "%s after %s", later, ended)
			assert.Equal(t, ended, run.GetStatus())
		}
	}
}
