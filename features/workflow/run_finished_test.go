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

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// finishedRuns collects what the run-finished hook reports.
type finishedRuns struct {
	mu   sync.Mutex
	runs []FinishedRun
}

func (f *finishedRuns) hook(run FinishedRun) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs = append(f.runs, run)
}

func (f *finishedRuns) of(id string) []FinishedRun {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []FinishedRun
	for _, r := range f.runs {
		if r.ExecutionID == id {
			out = append(out, r)
		}
	}
	return out
}

// waitOne waits for the hook's report of execution id and checks that it came once.
func (f *finishedRuns) waitOne(t *testing.T, id string) FinishedRun {
	t.Helper()
	eventually(t, "the run-finished hook reports "+id, func() bool { return len(f.of(id)) > 0 })
	time.Sleep(50 * time.Millisecond) // a second report would arrive by now
	got := f.of(id)
	require.Len(t, got, 1, "reported once")
	return got[0]
}

// The run-finished hook is called once, after the terminal snapshot is stored, for a run
// that completes, fails, is cancelled, or is refused at start, through the real engine
// over a real execution store; an execution with no run record is not reported.
func TestRunFinishedHook_CompletedFailedCancelledRefused(t *testing.T) {
	store := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	reports := &finishedRuns{}
	e := newExecutionStoreEngine(t, store, WithRunFinishedHook(reports.hook))
	fanned := manualRunRecord
	fanned.FanoutID = testFanoutID(1)
	ctx := runRecordCtx("client-1", fanned)

	done := runToCompletion(t, e, ctx, twoStepWorkflow("ok-wf"))
	got := reports.waitOne(t, done.ID)
	assert.Equal(t, FinishedRun{TenantID: "client-1", ExecutionID: done.ID, WorkflowName: "ok-wf", Status: StatusCompleted, Record: fanned}, got)
	stored, err := store.Get(context.Background(), "client-1", done.ID)
	require.NoError(t, err)
	assert.Equal(t, string(StatusCompleted), stored.Status, "reported after the terminal snapshot is stored")

	failed := runToCompletion(t, e, runRecordCtx("client-1", manualRunRecord), Workflow{Name: "bad-wf", Steps: []Step{{Name: "no-module", Type: StepTypeTask}}})
	require.Equal(t, StatusFailed, failed.GetStatus())
	assert.Equal(t, StatusFailed, reports.waitOne(t, failed.ID).Status)

	slow, err := e.ExecuteWorkflow(runRecordCtx("client-1", manualRunRecord), Workflow{Name: "slow-wf", Steps: []Step{delayStep("wait", 30*time.Second)}}, nil)
	require.NoError(t, err)
	eventually(t, "the slow run is running", func() bool { return slow.GetStatus() == StatusRunning })
	require.NoError(t, e.CancelExecution(slow.ID))
	waitForWorkflowCompletion(t, slow, 5*time.Second)
	assert.Equal(t, StatusCancelled, reports.waitOne(t, slow.ID).Status, "the cancel's write and the run's own final write report once")

	refused, err := e.ExecuteWorkflow(runRecordCtx("client-1", manualRunRecord),
		Workflow{Name: "needs-input", Steps: []Step{delayStep("x", time.Millisecond)}, Inputs: []InputSpec{{Name: "ring", Type: InputTypeString, Required: true}}}, nil)
	require.Error(t, err)
	require.NotNil(t, refused)
	assert.Equal(t, StatusFailed, reports.waitOne(t, refused.ID).Status, "a refused start is a failed run")

	plain := runToCompletion(t, e, execStoreCtx("client-1"), twoStepWorkflow("no-record"))
	time.Sleep(50 * time.Millisecond)
	assert.Empty(t, reports.of(plain.ID), "an execution with no run record is not reported")
}

// A run that stops at an approval gate is reported once, when it finishes after the
// decision: an approved run as completed, a rejected run as failed, not when it suspends.
func TestRunFinishedHook_ApprovalApprovedAndRejected(t *testing.T) {
	for _, tc := range []struct {
		decision string
		want     ExecutionStatus
	}{{business.ApprovalStatusApproved, StatusCompleted}, {business.ApprovalStatusRejected, StatusFailed}} {
		t.Run(tc.decision, func(t *testing.T) {
			h := newApprovalHarness(t)
			reports := &finishedRuns{}
			store := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
			e := h.engine(WithExecutionStore(store), WithRunFinishedHook(reports.hook))
			fanned := manualRunRecord
			fanned.FanoutID = testFanoutID(2)
			exec, approval := suspendWithRecord(t, h, e, fanned)
			assert.Empty(t, reports.of(exec.ID), "a suspended run is not finished")

			h.decide(approval, tc.decision)
			_, err := e.ResumeFromApproval(context.Background(), approvalTestTenant, approval.ApprovalID)
			require.NoError(t, err)
			eventually(t, "the run finishes", func() bool { return execStatus(e, exec.ID) == tc.want })
			got := reports.waitOne(t, exec.ID)
			assert.Equal(t, tc.want, got.Status)
			assert.Equal(t, testFanoutID(2), got.Record.FanoutID, "the record is restored from the checkpoint")
			assert.Equal(t, approvalTestTenant, got.TenantID)
		})
	}
}
