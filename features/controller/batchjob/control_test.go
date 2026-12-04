// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package batchjob_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/batchjob"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

type controlFunc func(ctx context.Context, store business.BatchJobStore, jobID, actor string) (*business.BatchJob, error)

// resumeOnStore calls the executor's Resume over store without starting the run.
func resumeOnStore(ctx context.Context, store business.BatchJobStore, jobID, actor string) (*business.BatchJob, error) {
	exec := batchjob.NewRollingBatchExecutor(store, nil, nil, nil, logging.NewNoopLogger())
	job, run, err := exec.Resume(ctx, jobID, actor)
	if err == nil && run == nil {
		return nil, errors.New("resume returned no run")
	}
	if err != nil && run != nil {
		return nil, errors.New("resume returned a run with an error")
	}
	return job, err
}

var controlActions = map[string]controlFunc{
	"pause":  batchjob.Pause,
	"resume": resumeOnStore,
	"cancel": batchjob.Cancel,
}

func newControlStore(t *testing.T) (context.Context, business.BatchJobStore) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	store := newTestBatchJobStore()
	require.NoError(t, store.Initialize(ctx))
	return ctx, store
}

func createJobWithStatus(t *testing.T, ctx context.Context, store business.BatchJobStore, id string, status business.BatchJobStatus, reason business.BatchJobPauseReason) {
	t.Helper()
	job := newPendingJob(id, 1)
	job.Targets = []string{"s-0"}
	job.Status = status
	job.PauseReason = reason
	require.NoError(t, store.CreateBatchJob(ctx, job))
}

func TestControl_UnknownJob(t *testing.T) {
	ctx, store := newControlStore(t)
	for name, fn := range controlActions {
		t.Run(name, func(t *testing.T) {
			_, err := fn(ctx, store, "no-such-job", "op-alice")
			require.ErrorIs(t, err, business.ErrBatchJobNotFound)
		})
	}
}

func TestControl_EmptyActorWritesNothing(t *testing.T) {
	ctx, store := newControlStore(t)
	createJobWithStatus(t, ctx, store, "job-no-actor", business.BatchJobStatusPaused, business.BatchJobPauseReasonOperator)
	for name, fn := range controlActions {
		t.Run(name, func(t *testing.T) {
			_, err := fn(ctx, store, "job-no-actor", "")
			require.Error(t, err)
			got, getErr := store.GetBatchJob(ctx, "job-no-actor")
			require.NoError(t, getErr)
			assert.Equal(t, business.BatchJobStatusPaused, got.Status)
			assert.Empty(t, got.ControlActions)
		})
	}
}

func TestControl_AllowedTransitions(t *testing.T) {
	cases := []struct {
		action     string
		from       business.BatchJobStatus
		fromReason business.BatchJobPauseReason
		to         business.BatchJobStatus
		toReason   business.BatchJobPauseReason
		recorded   business.BatchJobAction
	}{
		{"pause", business.BatchJobStatusPending, "", business.BatchJobStatusPaused, business.BatchJobPauseReasonOperator, business.BatchJobActionPause},
		{"pause", business.BatchJobStatusRunning, "", business.BatchJobStatusPaused, business.BatchJobPauseReasonOperator, business.BatchJobActionPause},
		{"cancel", business.BatchJobStatusPending, "", business.BatchJobStatusCancelled, "", business.BatchJobActionCancel},
		{"cancel", business.BatchJobStatusRunning, "", business.BatchJobStatusCancelled, "", business.BatchJobActionCancel},
		{"cancel", business.BatchJobStatusPaused, business.BatchJobPauseReasonOperator, business.BatchJobStatusCancelled, "", business.BatchJobActionCancel},
		{"cancel", business.BatchJobStatusPaused, business.BatchJobPauseReasonStepFailed, business.BatchJobStatusCancelled, "", business.BatchJobActionCancel},
		{"resume", business.BatchJobStatusPaused, business.BatchJobPauseReasonOperator, business.BatchJobStatusRunning, "", business.BatchJobActionResume},
	}
	for _, tc := range cases {
		t.Run(tc.action+" from "+string(tc.from)+" "+string(tc.fromReason), func(t *testing.T) {
			ctx, store := newControlStore(t)
			createJobWithStatus(t, ctx, store, "job-allowed", tc.from, tc.fromReason)

			before := time.Now().UTC()
			got, err := controlActions[tc.action](ctx, store, "job-allowed", "op-alice")
			require.NoError(t, err)
			assert.Equal(t, tc.to, got.Status)
			assert.Equal(t, tc.toReason, got.PauseReason)
			require.Len(t, got.ControlActions, 1)
			assert.Equal(t, tc.recorded, got.ControlActions[0].Action)
			assert.Equal(t, "op-alice", got.ControlActions[0].Actor)
			assert.False(t, got.ControlActions[0].At.Before(before))
			assert.Equal(t, time.UTC, got.ControlActions[0].At.Location())

			stored, err := store.GetBatchJob(ctx, "job-allowed")
			require.NoError(t, err)
			assert.Equal(t, got.Status, stored.Status)
			assert.Equal(t, got.ControlActions, stored.ControlActions)
		})
	}
}

func TestControl_RefusedTransitionsChangeNothing(t *testing.T) {
	type state struct {
		status business.BatchJobStatus
		reason business.BatchJobPauseReason
	}
	terminal := []state{
		{status: business.BatchJobStatusCompleted},
		{status: business.BatchJobStatusFailed},
		{status: business.BatchJobStatusRolledBack},
		{status: business.BatchJobStatusCancelled},
	}
	refused := map[string][]state{
		"pause":  append([]state{{business.BatchJobStatusPaused, business.BatchJobPauseReasonOperator}, {business.BatchJobStatusPaused, business.BatchJobPauseReasonStepFailed}}, terminal...),
		"cancel": terminal,
		"resume": append([]state{{status: business.BatchJobStatusPending}, {status: business.BatchJobStatusRunning}, {business.BatchJobStatusPaused, business.BatchJobPauseReasonStepFailed}}, terminal...),
	}
	for action, states := range refused {
		for _, st := range states {
			t.Run(action+" from "+string(st.status)+" "+string(st.reason), func(t *testing.T) {
				ctx, store := newControlStore(t)
				createJobWithStatus(t, ctx, store, "job-refused", st.status, st.reason)

				_, err := controlActions[action](ctx, store, "job-refused", "op-alice")
				require.ErrorIs(t, err, batchjob.ErrActionNotAllowed)

				got, getErr := store.GetBatchJob(ctx, "job-refused")
				require.NoError(t, getErr)
				assert.Equal(t, st.status, got.Status)
				assert.Equal(t, st.reason, got.PauseReason)
				assert.Empty(t, got.ControlActions)
			})
		}
	}
}

func TestControl_ResumeRefusedWithFailedStep(t *testing.T) {
	ctx, store := newControlStore(t)
	createJobWithStatus(t, ctx, store, "job-failed-step", business.BatchJobStatusPaused, business.BatchJobPauseReasonOperator)
	require.NoError(t, store.UpdateBatchStep(ctx, "job-failed-step", business.BatchStep{
		Index: 0, StewardIDs: []string{"s-0"}, Status: business.BatchStepStatusFailed, FailedIDs: []string{"s-0"},
	}))

	_, err := resumeOnStore(ctx, store, "job-failed-step", "op-alice")
	require.ErrorIs(t, err, batchjob.ErrActionNotAllowed)
	got, err := store.GetBatchJob(ctx, "job-failed-step")
	require.NoError(t, err)
	assert.Equal(t, business.BatchJobStatusPaused, got.Status)
	assert.Empty(t, got.ControlActions)
}

func TestControl_ConcurrentResumeOneWins(t *testing.T) {
	ctx, store := newControlStore(t)
	createJobWithStatus(t, ctx, store, "job-concurrent", business.BatchJobStatusPaused, business.BatchJobPauseReasonOperator)

	const callers = 8
	start := make(chan struct{})
	errs := make([]error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, errs[i] = resumeOnStore(ctx, store, "job-concurrent", "op-alice")
		}(i)
	}
	close(start)
	wg.Wait()

	succeeded := 0
	for _, err := range errs {
		if err == nil {
			succeeded++
			continue
		}
		assert.ErrorIs(t, err, batchjob.ErrActionNotAllowed)
	}
	assert.Equal(t, 1, succeeded)
	got, err := store.GetBatchJob(ctx, "job-concurrent")
	require.NoError(t, err)
	assert.Equal(t, business.BatchJobStatusRunning, got.Status)
	assert.Len(t, got.ControlActions, 1)
}

// statusFlippingStore is a fault-injecting decorator over the real store, not a mock.
// After each read it applies flip, which may change the stored job or the returned copy.
type statusFlippingStore struct {
	business.BatchJobStore
	flip  func(ctx context.Context, current *business.BatchJob)
	reads int
}

func (s *statusFlippingStore) GetBatchJob(ctx context.Context, id string) (*business.BatchJob, error) {
	job, err := s.BatchJobStore.GetBatchJob(ctx, id)
	if err == nil && s.flip != nil {
		s.reads++
		s.flip(ctx, job)
	}
	return job, err
}

func TestControl_PauseRedecidesAfterStatusMoved(t *testing.T) {
	ctx, store := newControlStore(t)
	createJobWithStatus(t, ctx, store, "job-moved", business.BatchJobStatusPending, "")
	flipping := &statusFlippingStore{BatchJobStore: store}
	flipping.flip = func(ctx context.Context, cur *business.BatchJob) {
		if flipping.reads == 1 {
			require.NoError(t, store.TransitionBatchJobStatus(ctx, cur.ID, business.BatchJobTransition{
				From: business.BatchJobStatusPending, To: business.BatchJobStatusRunning,
			}))
		}
	}

	got, err := batchjob.Pause(ctx, flipping, "job-moved", "op-alice")
	require.NoError(t, err)
	assert.Equal(t, business.BatchJobStatusPaused, got.Status)
	assert.Len(t, got.ControlActions, 1)
}

// staleReadStore reports every read with the pause reason stale, so each write
// the caller bases on it conflicts with the stored job.
func staleReadStore(store business.BatchJobStore, stale business.BatchJobPauseReason) *statusFlippingStore {
	return &statusFlippingStore{BatchJobStore: store, flip: func(_ context.Context, cur *business.BatchJob) {
		cur.PauseReason = stale
	}}
}

func TestControl_GivesUpAfterThreeConflicts(t *testing.T) {
	t.Run("cancel", func(t *testing.T) {
		ctx, store := newControlStore(t)
		createJobWithStatus(t, ctx, store, "job-churn", business.BatchJobStatusPaused, business.BatchJobPauseReasonOperator)
		stale := staleReadStore(store, business.BatchJobPauseReasonStepFailed)

		_, err := batchjob.Cancel(ctx, stale, "job-churn", "op-alice")
		require.ErrorIs(t, err, batchjob.ErrActionConflict)
		assert.NotErrorIs(t, err, batchjob.ErrActionNotAllowed)
		assert.Equal(t, 3, stale.reads)
		got, getErr := store.GetBatchJob(ctx, "job-churn")
		require.NoError(t, getErr)
		assert.Empty(t, got.ControlActions)
		assert.Equal(t, business.BatchJobStatusPaused, got.Status)
		assert.Equal(t, business.BatchJobPauseReasonOperator, got.PauseReason)
	})
	t.Run("resume", func(t *testing.T) {
		ctx, store := newControlStore(t)
		createJobWithStatus(t, ctx, store, "job-churn", business.BatchJobStatusPaused, business.BatchJobPauseReasonStepFailed)
		stale := staleReadStore(store, business.BatchJobPauseReasonOperator)
		exec := batchjob.NewRollingBatchExecutor(stale, nil, nil, nil, logging.NewNoopLogger())

		job, run, err := exec.Resume(ctx, "job-churn", "op-alice")
		require.ErrorIs(t, err, batchjob.ErrActionConflict)
		assert.Nil(t, job)
		assert.Nil(t, run)
		assert.Equal(t, 3, stale.reads)
		got, getErr := store.GetBatchJob(ctx, "job-churn")
		require.NoError(t, getErr)
		assert.Empty(t, got.ControlActions)
		assert.Equal(t, business.BatchJobPauseReasonStepFailed, got.PauseReason)
	})
}

// A step_failed pause is refused by the resume rule and, independently, by the
// store's state machine, even when no failed step is stored.
func TestControl_ResumeRefusedForFailurePauseWithoutFailedStep(t *testing.T) {
	ctx, store := newControlStore(t)
	createJobWithStatus(t, ctx, store, "job-failure-pause", business.BatchJobStatusPaused, business.BatchJobPauseReasonStepFailed)

	_, err := resumeOnStore(ctx, store, "job-failure-pause", "op-alice")
	require.ErrorIs(t, err, batchjob.ErrActionNotAllowed)

	storeErr := store.TransitionBatchJobStatus(ctx, "job-failure-pause", business.BatchJobTransition{
		From: business.BatchJobStatusPaused, FromPauseReason: business.BatchJobPauseReasonStepFailed,
		To:     business.BatchJobStatusRunning,
		Action: &business.BatchJobControlAction{Action: business.BatchJobActionResume, Actor: "op-alice", At: time.Now().UTC()},
	})
	require.ErrorIs(t, storeErr, business.ErrInvalidBatchJobTransition)

	got, getErr := store.GetBatchJob(ctx, "job-failure-pause")
	require.NoError(t, getErr)
	assert.Equal(t, business.BatchJobStatusPaused, got.Status)
	assert.Empty(t, got.ControlActions)
}
