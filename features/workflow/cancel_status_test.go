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
			return s.DecideApproval(ctx, rec.TenantID, rec.ApprovalID, business.ApprovalStatusApproved, "alice", "", time.Now())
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
	h := newApprovalHarness(t)
	runs := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	first, other := h.engine(WithExecutionStore(runs)), h.engine(WithExecutionStore(runs))
	run, rec := h.runToGate(first, gatedWorkflow(time.Millisecond), nil)
	assert.ErrorIs(t, other.CancelExecution(run.ID), ErrExecutionNotFound, "only the node that holds the run cancels it")

	require.NoError(t, first.CancelExecution(run.ID))
	stored, err := first.storedExecution(context.Background(), approvalTestTenant, run.ID)
	require.NoError(t, err)
	assert.True(t, stored.cancelRequested, "the stored run says that a cancel ended it")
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

	// A write that landed although its answer was an error is seen by the next cancel.
	lost, _ := h.runToGate(h.engine(), gatedWorkflow(time.Millisecond), nil)
	e.executions[lost.ID] = lost
	e.approvalStore = &cancelRefusingStore{ApprovalStore: h.store, writes: true}
	require.Error(t, e.CancelExecution(lost.ID))
	assert.Equal(t, StatusAwaitingApproval, lost.GetStatus())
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
	case <-time.After(10 * time.Second):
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
				require.ErrorIs(t, err, ErrRunCancelled)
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
