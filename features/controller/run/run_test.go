// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
	_ "modernc.org/sqlite"
)

// newTestRunStore opens an in-memory SQLite database, initializes the RunStoreSQL
// schema, and returns the store. The database is closed automatically via t.Cleanup.
func newTestRunStore(t *testing.T) *RunStoreSQL {
	t.Helper()

	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err, "open in-memory sqlite")
	t.Cleanup(func() { _ = db.Close() })

	store := NewRunStoreSQL(db)
	require.NoError(t, store.Init(context.Background()), "Init must succeed")
	return store
}

// sampleRun returns a populated RunRecord suitable for tests.
func sampleRun(runID, tenantID string) *RunRecord {
	return &RunRecord{
		RunID:     runID,
		TenantID:  tenantID,
		CreatedBy: "user-1",
		CreatedAt: time.Now().UTC().Truncate(time.Second),
		Status:    RunStatusPending,
		Filter:    fleet.Filter{TenantID: tenantID, OS: "linux"},
		ScriptRef: "scripts/deploy.sh",
		Shell:     scriptmodule.ShellBash,
		JobCount:  2,
	}
}

// sampleJob returns a populated JobRecord suitable for tests.
func sampleJob(jobID, runID, deviceID string) *JobRecord {
	return &JobRecord{
		JobID:     jobID,
		RunID:     runID,
		DeviceID:  deviceID,
		Status:    JobStatusPending,
		CreatedAt: time.Now().UTC().Truncate(time.Second),
	}
}

// ---- RunStoreSQL tests -------------------------------------------------------

func TestRunStoreSQL_Init_Idempotent(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	store := NewRunStoreSQL(db)

	require.NoError(t, store.Init(context.Background()), "first Init must succeed")
	require.NoError(t, store.Init(context.Background()), "second Init must succeed (idempotent)")

	// Tables must exist
	var count int
	require.NoError(t, db.QueryRow("SELECT COUNT(*) FROM script_runs").Scan(&count))
	require.NoError(t, db.QueryRow("SELECT COUNT(*) FROM script_run_jobs").Scan(&count))

	// Index must exist
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='script_run_jobs'`)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()

	var indexFound bool
	for rows.Next() {
		var name string
		require.NoError(t, rows.Scan(&name))
		if name == "idx_srj_run_id" {
			indexFound = true
		}
	}
	require.NoError(t, rows.Err())
	assert.True(t, indexFound, "idx_srj_run_id index must exist")
}

func TestNewRunStoreSQLFromDSN_HappyPath(t *testing.T) {
	dsn := filepath.Join(t.TempDir(), "runs.db")

	store, err := NewRunStoreSQLFromDSN(dsn)
	require.NoError(t, err, "valid DSN must open a usable store")
	require.NotNil(t, store)
	t.Cleanup(func() { _ = store.Close() })

	// The store must be usable: Init creates the schema, and the pool's
	// connections carry the busy_timeout from the DSN.
	require.NoError(t, store.Init(context.Background()), "Init must succeed on store from DSN")

	var busyTimeout int
	require.NoError(t, store.db.QueryRow("PRAGMA busy_timeout").Scan(&busyTimeout))
	assert.Equal(t, int(sqlitefile.LockWait.Milliseconds()), busyTimeout, "busy_timeout on a connection from the constructor's pool")

	// And the store must accept writes via the normal API.
	require.NoError(t, store.CreateRun(sampleRun("run-dsn-1", "tenant-dsn")))
	got, err := store.GetRun("run-dsn-1")
	require.NoError(t, err)
	assert.Equal(t, "tenant-dsn", got.TenantID)
}

func TestNewRunStoreSQLFromDSN_PragmaFailsOnUnreachablePath(t *testing.T) {
	// A DSN pointing into a non-existent directory cannot be opened on disk;
	// sqlitefile.Open surfaces the failure.
	dsn := filepath.Join(t.TempDir(), "no-such-subdir", "runs.db")

	store, err := NewRunStoreSQLFromDSN(dsn)
	require.Error(t, err, "DSN under a missing directory must surface as an error")
	assert.Nil(t, store, "no store should be returned on open failure")
	assert.Contains(t, err.Error(), "run store:", "error must be wrapped by NewRunStoreSQLFromDSN")
}

func TestNewRunStoreSQLFromDSN_EmptyDSN(t *testing.T) {
	// An empty DSN opens an anonymous in-memory database, as ":memory:" does,
	// on a pool pinned to one connection.
	store, err := NewRunStoreSQLFromDSN("")
	require.NoError(t, err)
	require.NotNil(t, store)
	t.Cleanup(func() { _ = store.Close() })

	require.NoError(t, store.Init(context.Background()))
	assert.Equal(t, 1, store.db.Stats().MaxOpenConnections)
}

func TestRunStoreSQL_CreateRun_GetRun(t *testing.T) {
	store := newTestRunStore(t)

	run := sampleRun("run-001", "tenant-abc")
	require.NoError(t, store.CreateRun(run))

	got, err := store.GetRun("run-001")
	require.NoError(t, err)

	assert.Equal(t, run.RunID, got.RunID)
	assert.Equal(t, run.TenantID, got.TenantID)
	assert.Equal(t, run.CreatedBy, got.CreatedBy)
	assert.Equal(t, run.Status, got.Status)
	assert.Equal(t, run.ScriptRef, got.ScriptRef)
	assert.Equal(t, run.Shell, got.Shell)
	assert.Equal(t, run.JobCount, got.JobCount)
	assert.Equal(t, run.Filter.OS, got.Filter.OS)
	assert.Equal(t, run.Filter.TenantID, got.Filter.TenantID)
}

func TestRunStoreSQL_GetRun_NotFound(t *testing.T) {
	store := newTestRunStore(t)

	_, err := store.GetRun("nonexistent")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrNotFound), "expected ErrNotFound, got %v", err)
}

func TestRunStoreSQL_CreateRun_InlineContent(t *testing.T) {
	store := newTestRunStore(t)

	run := &RunRecord{
		RunID:         "run-inline",
		TenantID:      "tenant-x",
		CreatedAt:     time.Now().UTC(),
		Status:        RunStatusPending,
		InlineContent: "#!/bin/bash\necho hello",
		Shell:         scriptmodule.ShellBash,
	}
	require.NoError(t, store.CreateRun(run))

	got, err := store.GetRun("run-inline")
	require.NoError(t, err)
	assert.Equal(t, run.InlineContent, got.InlineContent)
}

func TestRunStoreSQL_CreateJob_And_ListRunJobs(t *testing.T) {
	store := newTestRunStore(t)

	run := sampleRun("run-002", "tenant-abc")
	require.NoError(t, store.CreateRun(run))

	j1 := sampleJob("job-001", "run-002", "device-alpha")
	j2 := sampleJob("job-002", "run-002", "device-beta")
	j2.CreatedAt = j2.CreatedAt.Add(time.Second) // ensure ordering

	require.NoError(t, store.CreateJob(j1))
	require.NoError(t, store.CreateJob(j2))

	jobs, err := store.ListRunJobs("run-002")
	require.NoError(t, err)
	require.Len(t, jobs, 2)

	// Ordered by created_at ASC
	assert.Equal(t, "job-001", jobs[0].JobID)
	assert.Equal(t, "job-002", jobs[1].JobID)
	assert.Equal(t, "device-alpha", jobs[0].DeviceID)
	assert.Equal(t, "device-beta", jobs[1].DeviceID)
	assert.Equal(t, "run-002", jobs[0].RunID)
}

func TestRunStoreSQL_ListRunJobs_EmptyForUnknownRun(t *testing.T) {
	store := newTestRunStore(t)

	jobs, err := store.ListRunJobs("no-such-run")
	require.NoError(t, err)
	assert.Empty(t, jobs)
}

func TestRunStoreSQL_UpdateJobStatus_NonTerminal(t *testing.T) {
	store := newTestRunStore(t)

	run := sampleRun("run-003", "tenant-abc")
	require.NoError(t, store.CreateRun(run))

	j := sampleJob("job-003", "run-003", "device-gamma")
	require.NoError(t, store.CreateJob(j))

	require.NoError(t, store.UpdateJobStatus("job-003", JobStatusRunning, "exec-xyz"))

	jobs, err := store.ListRunJobs("run-003")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, JobStatusRunning, jobs[0].Status)
	assert.Equal(t, "exec-xyz", jobs[0].ExecutionID)
	assert.Nil(t, jobs[0].CompletedAt, "completed_at must remain nil for non-terminal status")
}

func TestRunStoreSQL_UpdateJobStatus_Terminal_SetsCompletedAt(t *testing.T) {
	store := newTestRunStore(t)

	run := sampleRun("run-004", "tenant-abc")
	require.NoError(t, store.CreateRun(run))

	j := sampleJob("job-004", "run-004", "device-delta")
	require.NoError(t, store.CreateJob(j))

	before := time.Now().UTC().Add(-time.Second)
	require.NoError(t, store.UpdateJobStatus("job-004", JobStatusCompleted, "exec-done"))
	after := time.Now().UTC().Add(time.Second)

	jobs, err := store.ListRunJobs("run-004")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, JobStatusCompleted, jobs[0].Status)
	require.NotNil(t, jobs[0].CompletedAt, "completed_at must be set for terminal status")
	assert.True(t, jobs[0].CompletedAt.After(before) && jobs[0].CompletedAt.Before(after),
		"completed_at must be set to approximately now")
}

func TestRunStoreSQL_UpdateRunStatus(t *testing.T) {
	store := newTestRunStore(t)

	run := sampleRun("run-005", "tenant-abc")
	require.NoError(t, store.CreateRun(run))

	require.NoError(t, store.UpdateRunStatus("run-005", RunStatusRunning))

	got, err := store.GetRun("run-005")
	require.NoError(t, err)
	assert.Equal(t, RunStatusRunning, got.Status)
}

func TestRunStoreSQL_UpdateRunCounts(t *testing.T) {
	store := newTestRunStore(t)

	run := sampleRun("run-006", "tenant-abc")
	require.NoError(t, store.CreateRun(run))

	require.NoError(t, store.UpdateRunCounts("run-006", 1, 1))

	got, err := store.GetRun("run-006")
	require.NoError(t, err)
	assert.Equal(t, 1, got.CompletedJobs)
	assert.Equal(t, 1, got.FailedJobs)
}

func TestRunStoreSQL_CreateJob_WithExecutionID(t *testing.T) {
	store := newTestRunStore(t)

	run := sampleRun("run-007", "tenant-abc")
	require.NoError(t, store.CreateRun(run))

	j := sampleJob("job-007", "run-007", "device-epsilon")
	j.ExecutionID = "exec-pre-assigned"
	require.NoError(t, store.CreateJob(j))

	jobs, err := store.ListRunJobs("run-007")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, "exec-pre-assigned", jobs[0].ExecutionID)
}

// ---- RunStatus / JobStatus helpers ------------------------------------------

func TestRunStatus_IsTerminal(t *testing.T) {
	assert.False(t, RunStatusPending.IsTerminal())
	assert.False(t, RunStatusRunning.IsTerminal())
	assert.True(t, RunStatusCompleted.IsTerminal())
	assert.True(t, RunStatusFailed.IsTerminal())
	assert.True(t, RunStatusCancelled.IsTerminal())
}

func TestJobStatus_IsTerminal(t *testing.T) {
	assert.False(t, JobStatusPending.IsTerminal())
	assert.False(t, JobStatusRunning.IsTerminal())
	assert.True(t, JobStatusCompleted.IsTerminal())
	assert.True(t, JobStatusFailed.IsTerminal())
	assert.True(t, JobStatusCancelled.IsTerminal())
}

// ---- Manager tests ----------------------------------------------------------

func newTestManager(t *testing.T) (*Manager, *RunStoreSQL) {
	t.Helper()
	store := newTestRunStore(t)
	manager := NewManager(store, nil)
	return manager, store
}

func TestManager_GetRun_NotFound(t *testing.T) {
	manager, _ := newTestManager(t)

	_, err := manager.GetRun(context.Background(), "no-such-run")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrNotFound))
}

func TestManager_GetRun_Found(t *testing.T) {
	manager, store := newTestManager(t)

	run := sampleRun("run-mgr-1", "tenant-abc")
	require.NoError(t, store.CreateRun(run))

	got, err := manager.GetRun(context.Background(), "run-mgr-1")
	require.NoError(t, err)
	assert.Equal(t, "run-mgr-1", got.RunID)
}

func TestManager_ListRunJobs_NotFound(t *testing.T) {
	manager, _ := newTestManager(t)

	_, err := manager.ListRunJobs(context.Background(), "no-such-run")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrNotFound))
}

func TestManager_ListRunJobs_ReturnsJobs(t *testing.T) {
	manager, store := newTestManager(t)

	run := sampleRun("run-mgr-2", "tenant-abc")
	require.NoError(t, store.CreateRun(run))
	require.NoError(t, store.CreateJob(sampleJob("job-mgr-1", "run-mgr-2", "dev-a")))
	require.NoError(t, store.CreateJob(sampleJob("job-mgr-2", "run-mgr-2", "dev-b")))

	jobs, err := manager.ListRunJobs(context.Background(), "run-mgr-2")
	require.NoError(t, err)
	assert.Len(t, jobs, 2)
}

func TestManager_CancelRun_NotFound(t *testing.T) {
	manager, _ := newTestManager(t)

	err := manager.CancelRun(context.Background(), "no-such-run")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrNotFound))
}

func TestManager_CancelRun_AlreadyTerminal(t *testing.T) {
	manager, store := newTestManager(t)

	run := sampleRun("run-term", "tenant-abc")
	run.Status = RunStatusCompleted
	require.NoError(t, store.CreateRun(run))

	err := manager.CancelRun(context.Background(), "run-term")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrAlreadyTerminal))
}

func TestManager_CancelRun_CancelsRunAndJobs(t *testing.T) {
	manager, store := newTestManager(t)

	run := sampleRun("run-cancel", "tenant-abc")
	run.Status = RunStatusRunning
	require.NoError(t, store.CreateRun(run))

	j1 := sampleJob("job-c1", "run-cancel", "dev-alpha")
	j1.Status = JobStatusRunning
	j2 := sampleJob("job-c2", "run-cancel", "dev-beta")
	j2.Status = JobStatusCompleted // already terminal — must NOT be overwritten

	require.NoError(t, store.CreateJob(j1))
	require.NoError(t, store.CreateJob(j2))

	require.NoError(t, manager.CancelRun(context.Background(), "run-cancel"))

	// Run must be cancelled
	got, err := store.GetRun("run-cancel")
	require.NoError(t, err)
	assert.Equal(t, RunStatusCancelled, got.Status)

	// Non-terminal job must be cancelled
	jobs, err := store.ListRunJobs("run-cancel")
	require.NoError(t, err)
	require.Len(t, jobs, 2)

	jobsByID := map[string]*JobRecord{}
	for _, j := range jobs {
		jobsByID[j.JobID] = j
	}

	assert.Equal(t, JobStatusCancelled, jobsByID["job-c1"].Status, "running job must be cancelled")
	assert.Equal(t, JobStatusCompleted, jobsByID["job-c2"].Status, "completed job must remain completed")
}

func TestManager_CancelRun_AlreadyCancelled(t *testing.T) {
	manager, store := newTestManager(t)

	run := sampleRun("run-already-cancelled", "tenant-abc")
	run.Status = RunStatusCancelled
	require.NoError(t, store.CreateRun(run))

	err := manager.CancelRun(context.Background(), "run-already-cancelled")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrAlreadyTerminal))
}

// ---- RecordJobCompletion tests ----------------------------------------------

// TestManager_RecordJobCompletion_AdvancesRunToCompleted verifies AC3: once the
// last job in a run reaches a terminal state, the run transitions to completed.
func TestManager_RecordJobCompletion_AdvancesRunToCompleted(t *testing.T) {
	manager, store := newTestManager(t)

	run := sampleRun("run-rjc-1", "tenant-abc")
	run.Status = RunStatusRunning
	run.JobCount = 2
	require.NoError(t, store.CreateRun(run))
	require.NoError(t, store.CreateJob(sampleJob("job-rjc-1", "run-rjc-1", "dev-a")))
	require.NoError(t, store.CreateJob(sampleJob("job-rjc-2", "run-rjc-1", "dev-b")))

	// First job completes — run must remain running (one job still pending).
	require.NoError(t, manager.RecordJobCompletion(context.Background(), "run-rjc-1", "job-rjc-1", "exec-a", false))

	got, err := store.GetRun("run-rjc-1")
	require.NoError(t, err)
	assert.Equal(t, RunStatusRunning, got.Status, "run must stay running while a job is pending")
	assert.Equal(t, 1, got.CompletedJobs)
	assert.Equal(t, 0, got.FailedJobs)

	// Second (final) job completes — run must transition to completed.
	require.NoError(t, manager.RecordJobCompletion(context.Background(), "run-rjc-1", "job-rjc-2", "exec-b", false))

	got, err = store.GetRun("run-rjc-1")
	require.NoError(t, err)
	assert.Equal(t, RunStatusCompleted, got.Status, "run must be completed once all jobs are terminal")
	assert.Equal(t, 2, got.CompletedJobs)
	assert.Equal(t, 0, got.FailedJobs)

	// Both jobs must carry their execution IDs and terminal status.
	jobs, err := store.ListRunJobs("run-rjc-1")
	require.NoError(t, err)
	require.Len(t, jobs, 2)
	for _, j := range jobs {
		assert.Equal(t, JobStatusCompleted, j.Status)
		assert.NotNil(t, j.CompletedAt)
	}
}

// TestManager_RecordJobCompletion_FailedJobMarksRunFailed verifies that a run
// with at least one failed job transitions to failed (not completed) once all
// jobs are terminal.
func TestManager_RecordJobCompletion_FailedJobMarksRunFailed(t *testing.T) {
	manager, store := newTestManager(t)

	run := sampleRun("run-rjc-2", "tenant-abc")
	run.Status = RunStatusRunning
	run.JobCount = 2
	require.NoError(t, store.CreateRun(run))
	require.NoError(t, store.CreateJob(sampleJob("job-f1", "run-rjc-2", "dev-a")))
	require.NoError(t, store.CreateJob(sampleJob("job-f2", "run-rjc-2", "dev-b")))

	require.NoError(t, manager.RecordJobCompletion(context.Background(), "run-rjc-2", "job-f1", "exec-a", false))
	require.NoError(t, manager.RecordJobCompletion(context.Background(), "run-rjc-2", "job-f2", "exec-b", true))

	got, err := store.GetRun("run-rjc-2")
	require.NoError(t, err)
	assert.Equal(t, RunStatusFailed, got.Status, "run must be failed when a job failed")
	assert.Equal(t, 1, got.CompletedJobs)
	assert.Equal(t, 1, got.FailedJobs)
}

// TestManager_RecordJobCompletion_LeavesTerminalRunUntouched verifies that a
// late completion callback does not resurrect a run that is already terminal
// (e.g. cancelled via DELETE).
func TestManager_RecordJobCompletion_LeavesTerminalRunUntouched(t *testing.T) {
	manager, store := newTestManager(t)

	run := sampleRun("run-rjc-3", "tenant-abc")
	run.Status = RunStatusCancelled
	run.JobCount = 1
	require.NoError(t, store.CreateRun(run))
	require.NoError(t, store.CreateJob(sampleJob("job-late", "run-rjc-3", "dev-a")))

	require.NoError(t, manager.RecordJobCompletion(context.Background(), "run-rjc-3", "job-late", "exec-late", false))

	got, err := store.GetRun("run-rjc-3")
	require.NoError(t, err)
	assert.Equal(t, RunStatusCancelled, got.Status, "cancelled run must stay cancelled after a late completion")
}

// TestManager_RecordJobCompletion_CancelledJobIsTerminal verifies that a
// cancelled job counts as terminal for run aggregation but toward neither the
// completed nor failed counters.
func TestManager_RecordJobCompletion_CancelledJobIsTerminal(t *testing.T) {
	manager, store := newTestManager(t)

	run := sampleRun("run-rjc-4", "tenant-abc")
	run.Status = RunStatusRunning
	run.JobCount = 2
	require.NoError(t, store.CreateRun(run))

	j1 := sampleJob("job-x1", "run-rjc-4", "dev-a")
	j2 := sampleJob("job-x2", "run-rjc-4", "dev-b")
	j2.Status = JobStatusCancelled // already cancelled
	require.NoError(t, store.CreateJob(j1))
	require.NoError(t, store.CreateJob(j2))

	// Completing the only non-terminal job makes all jobs terminal.
	require.NoError(t, manager.RecordJobCompletion(context.Background(), "run-rjc-4", "job-x1", "exec-a", false))

	got, err := store.GetRun("run-rjc-4")
	require.NoError(t, err)
	assert.Equal(t, RunStatusCompleted, got.Status, "run completes once all jobs terminal")
	assert.Equal(t, 1, got.CompletedJobs)
	assert.Equal(t, 0, got.FailedJobs)
}

// TestManager_RefreshRun_AllJobsCancelledEndsCancelled verifies that a run
// whose every job is cancelled ends cancelled with no completed or failed job,
// while a run with a completed job beside a cancelled one still ends completed.
func TestManager_RefreshRun_AllJobsCancelledEndsCancelled(t *testing.T) {
	for name, tc := range map[string]struct {
		statuses  []JobStatus
		want      RunStatus
		completed int
	}{
		"all cancelled":           {[]JobStatus{JobStatusCancelled, JobStatusCancelled}, RunStatusCancelled, 0},
		"one cancelled, one done": {[]JobStatus{JobStatusCancelled, JobStatusCompleted}, RunStatusCompleted, 1},
		"single job, cancelled":   {[]JobStatus{JobStatusCancelled}, RunStatusCancelled, 0},
	} {
		t.Run(name, func(t *testing.T) {
			manager, store := newTestManager(t)
			run := sampleRun("run-refresh", "tenant-abc")
			run.Status = RunStatusRunning
			run.JobCount = len(tc.statuses)
			require.NoError(t, store.CreateRun(run))
			for i, status := range tc.statuses {
				job := sampleJob(fmt.Sprintf("job-refresh-%d", i), "run-refresh", fmt.Sprintf("dev-%d", i))
				job.Status = status
				require.NoError(t, store.CreateJob(job))
			}

			require.NoError(t, manager.refreshRun("run-refresh"))

			got, err := store.GetRun("run-refresh")
			require.NoError(t, err)
			assert.Equal(t, tc.want, got.Status)
			assert.Equal(t, tc.completed, got.CompletedJobs)
			assert.Equal(t, 0, got.FailedJobs)
		})
	}
}

// TestManager_RecordJobResult_CancelledJobIsNotOverwritten: a late result for a
// cancelled job returns ErrJobAlreadyTerminal and leaves every field alone.
func TestManager_RecordJobResult_CancelledJobIsNotOverwritten(t *testing.T) {
	manager, store := newTestManager(t)
	run := sampleRun("run-late-1", "tenant-abc")
	run.Status = RunStatusCancelled
	run.JobCount = 1
	require.NoError(t, store.CreateRun(run))
	job := sampleJob("job-late-1", "run-late-1", "dev-a")
	job.Status = JobStatusCancelled
	require.NoError(t, store.CreateJob(job))

	err := manager.RecordJobResult(context.Background(), "run-late-1", "job-late-1", "exec-late", false, "late out", "late err", 7)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrJobAlreadyTerminal)
	var terminal *scriptmodule.JobAlreadyTerminalError
	require.ErrorAs(t, err, &terminal)
	assert.Equal(t, "cancelled", terminal.Status)

	jobs, err := store.ListRunJobs("run-late-1")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, JobStatusCancelled, jobs[0].Status)
	assert.Empty(t, jobs[0].Output)
	assert.Empty(t, jobs[0].Stderr)
	assert.Equal(t, 0, jobs[0].ExitCode)
	assert.Empty(t, jobs[0].ExecutionID)

	got, err := store.GetRun("run-late-1")
	require.NoError(t, err)
	assert.Equal(t, 0, got.CompletedJobs, "run counts are not touched")
	assert.Equal(t, 0, got.FailedJobs)
}

// TestManager_RecordActionResult_ExpiredJobKeepsResultCode: a late action result
// for an expired job leaves its result code unchanged.
func TestManager_RecordActionResult_ExpiredJobKeepsResultCode(t *testing.T) {
	manager, store := newTestManager(t)
	run := sampleRun("run-late-2", "tenant-abc")
	run.Status = RunStatusFailed
	run.JobCount = 1
	require.NoError(t, store.CreateRun(run))
	job := sampleJob("job-late-2", "run-late-2", "dev-a")
	job.Status = JobStatusPending
	require.NoError(t, store.CreateJob(job))
	changed, err := store.ExpireJobIfStatus("job-late-2", JobStatusPending, ResultCodeExpired, "", time.Now().UTC())
	require.NoError(t, err)
	require.True(t, changed)

	err = manager.RecordActionResult(context.Background(), "run-late-2", "job-late-2", "exec-late", "ok")
	assert.ErrorIs(t, err, ErrJobAlreadyTerminal)

	jobs, err := store.ListRunJobs("run-late-2")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, ResultCodeExpired, jobs[0].ResultCode)
	assert.Equal(t, JobStatusExpired, jobs[0].Status)
}

// ---- Close tests ------------------------------------------------------------

// TestRunStoreSQL_Close_ReleasesDBHandle verifies that Close releases the
// underlying connection. A leaked file-backed connection blocks temp-directory
// cleanup on Windows (Issue #1673 CI regression), so the file must be removable
// once Close has run.
func TestRunStoreSQL_Close_ReleasesDBHandle(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "runs.db")

	db, err := sql.Open("sqlite", "file:"+dbPath)
	require.NoError(t, err, "open file-backed sqlite")

	store := NewRunStoreSQL(db)
	require.NoError(t, store.Init(context.Background()), "Init must succeed")
	require.NoError(t, store.CreateRun(sampleRun("run-close-1", "tenant-abc")))

	require.NoError(t, store.Close(), "Close must succeed")

	// After Close the connection is released — operations must fail.
	_, err = store.GetRun("run-close-1")
	require.Error(t, err, "GetRun must fail after Close")

	// The DB file must be removable now that no handle is held open.
	require.NoError(t, os.Remove(dbPath), "db file must be removable after Close")
}

// TestRunStoreSQL_Close_NilDB verifies Close is safe on a zero-value store.
func TestRunStoreSQL_Close_NilDB(t *testing.T) {
	store := &RunStoreSQL{}
	require.NoError(t, store.Close())
}

// TestManager_Close_ClosesStore verifies Manager.Close propagates to a store
// that implements io.Closer.
func TestManager_Close_ClosesStore(t *testing.T) {
	store := newTestRunStore(t)
	manager := NewManager(store, nil)

	require.NoError(t, manager.Close(), "Manager.Close must succeed")

	_, err := store.GetRun("anything")
	require.Error(t, err, "store must be closed after Manager.Close")
}

// closerlessStore is a RunStore that does not implement io.Closer; used to
// verify Manager.Close is a no-op for non-closable stores.
type closerlessStore struct{ RunStore }

func TestManager_Close_NonClosableStore(t *testing.T) {
	manager := NewManager(closerlessStore{}, nil)
	require.NoError(t, manager.Close(), "Manager.Close must be a no-op for non-closable store")
}

// TestRunStore_Init_FreshDB_HasOutputColumns verifies Init on a fresh database
// creates the output/stderr/exit_code columns (via CREATE TABLE) and that Init is
// idempotent across repeated calls (Issue #1995 review B2).
func TestRunStore_Init_FreshDB_HasOutputColumns(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	store := NewRunStoreSQL(db)
	require.NoError(t, store.Init(context.Background()), "Init on fresh DB must succeed")
	// Idempotent: a second Init must not error.
	require.NoError(t, store.Init(context.Background()), "repeated Init must be idempotent")

	cols, err := store.jobColumns()
	require.NoError(t, err)
	assert.True(t, cols["output"], "fresh DB must have output column")
	assert.True(t, cols["stderr"], "fresh DB must have stderr column")
	assert.True(t, cols["exit_code"], "fresh DB must have exit_code column")
}

// TestRunStore_Init_OldSchema_MigratesColumns verifies that Init adds the
// output/stderr/exit_code columns to a pre-existing jobs table that lacks them
// (the upgrade-from-old-deployment case), and is idempotent across repeated calls
// (Issue #1995 review B2).
func TestRunStore_Init_OldSchema_MigratesColumns(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	// Create the pre-#1995 jobs table (no output/stderr/exit_code columns).
	const oldJobs = `
CREATE TABLE script_run_jobs (
    job_id        TEXT NOT NULL PRIMARY KEY,
    run_id        TEXT NOT NULL,
    device_id     TEXT NOT NULL,
    execution_id  TEXT,
    status        TEXT NOT NULL,
    created_at    DATETIME NOT NULL,
    completed_at  DATETIME
);`
	_, err = db.Exec(oldJobs)
	require.NoError(t, err)

	store := NewRunStoreSQL(db)

	before, err := store.jobColumns()
	require.NoError(t, err)
	require.False(t, before["output"], "precondition: old schema must lack output column")

	require.NoError(t, store.Init(context.Background()), "Init must migrate old schema")

	after, err := store.jobColumns()
	require.NoError(t, err)
	assert.True(t, after["output"], "migration must add output column")
	assert.True(t, after["stderr"], "migration must add stderr column")
	assert.True(t, after["exit_code"], "migration must add exit_code column")

	// Idempotent: running Init again on the now-migrated DB must not error or re-add.
	require.NoError(t, store.Init(context.Background()), "repeated Init must be idempotent after migration")

	// The migrated columns must be usable end-to-end.
	require.NoError(t, store.CreateRun(sampleRun("run-mig", "tenant-mig")))
	require.NoError(t, store.CreateJob(&JobRecord{
		JobID: "job-mig", RunID: "run-mig", DeviceID: "dev-mig",
		Status: JobStatusPending, CreatedAt: time.Now().UTC(),
	}))
	changed, err := store.UpdateJobResult("job-mig", JobStatusCompleted, "exec-mig", "hello\n", "", 0)
	require.NoError(t, err)
	require.True(t, changed)

	jobs, err := store.ListRunJobs("run-mig")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, "hello\n", jobs[0].Output)
	assert.Equal(t, 0, jobs[0].ExitCode)
}

// TestRunStore_Init_AlreadyMigrated_NoOp verifies that Init on a DB that already
// has the columns (current-schema fresh DB re-opened) is a no-op and idempotent
// (Issue #1995 review B2 — must not rely on error-string matching).
func TestRunStore_Init_AlreadyMigrated_NoOp(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	store := NewRunStoreSQL(db)
	require.NoError(t, store.Init(context.Background()))

	// migrateJobColumns called directly must be a clean no-op when columns exist.
	require.NoError(t, store.migrateJobColumns(), "migrate must be a no-op when columns already exist")
	require.NoError(t, store.migrateJobColumns(), "migrate must remain idempotent")
}

// failingCancelStore embeds the real in-memory queue store and overrides only
// Cancel to return a non-not-found error. Closing a sqlite-backed store cannot
// fail Cancel deterministically across providers, so the failure is injected
// at this single method; every other behaviour is the real store's.
type failingCancelStore struct {
	scriptmodule.QueueStore
	err error
}

func (f *failingCancelStore) Cancel(deviceID, executionID string) error {
	if f.err != nil {
		return f.err
	}
	return f.QueueStore.Cancel(deviceID, executionID)
}

func newQueueManager(t *testing.T, qs scriptmodule.QueueStore) (*Manager, *RunStoreSQL, *scriptmodule.ExecutionQueue) {
	t.Helper()
	store := newTestRunStore(t)
	queue := scriptmodule.NewExecutionQueue(scriptmodule.NewExecutionMonitor(), time.Hour, qs, nil, 0)
	t.Cleanup(queue.Stop)
	return NewManager(store, queue), store, queue
}

func queuedExec(id string) *scriptmodule.QueuedExecution {
	return &scriptmodule.QueuedExecution{ExecutionID: id, ScriptID: "script-" + id}
}

func TestManager_CancelRun_QueueCancelFailureIsReturned(t *testing.T) {
	boom := errors.New("queue store unavailable")
	real := scriptmodule.NewInMemoryQueueStore()
	manager, store, queue := newQueueManager(t, &failingCancelStore{QueueStore: real, err: boom})

	run := sampleRun("run-qfail", "tenant-abc")
	run.Status = RunStatusRunning
	require.NoError(t, store.CreateRun(run))
	job := sampleJob("job-qfail", "run-qfail", "dev-alpha")
	job.Status = JobStatusRunning
	job.ExecutionID = "exec-qfail"
	require.NoError(t, store.CreateJob(job))
	require.NoError(t, queue.QueueStepExecution(scriptmodule.NewStepCapability(), "dev-alpha", queuedExec("exec-qfail")))

	err := manager.CancelRun(context.Background(), "run-qfail")
	require.Error(t, err)
	assert.ErrorIs(t, err, boom)

	jobs, err := store.ListRunJobs("run-qfail")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, JobStatusRunning, jobs[0].Status, "job must stay non-terminal when the queue cancel fails")
	got, err := store.GetRun("run-qfail")
	require.NoError(t, err)
	assert.Equal(t, RunStatusRunning, got.Status, "run must stay non-terminal when the queue cancel fails")
}

func TestManager_CancelRun_RetryAfterQueueFailureCompletes(t *testing.T) {
	boom := errors.New("queue store unavailable")
	fs := &failingCancelStore{QueueStore: scriptmodule.NewInMemoryQueueStore(), err: boom}
	manager, store, queue := newQueueManager(t, fs)

	run := sampleRun("run-retry", "tenant-abc")
	run.Status = RunStatusRunning
	require.NoError(t, store.CreateRun(run))
	j1 := sampleJob("job-r1", "run-retry", "dev-alpha")
	j1.Status = JobStatusRunning
	j1.ExecutionID = "exec-r1"
	require.NoError(t, store.CreateJob(j1))
	require.NoError(t, queue.QueueStepExecution(scriptmodule.NewStepCapability(), "dev-alpha", queuedExec("exec-r1")))

	require.Error(t, manager.CancelRun(context.Background(), "run-retry"))

	fs.err = nil // store recovers; Cancel now reaches the real in-memory store

	require.NoError(t, manager.CancelRun(context.Background(), "run-retry"))
	got, err := store.GetRun("run-retry")
	require.NoError(t, err)
	assert.Equal(t, RunStatusCancelled, got.Status)
	jobs, err := store.ListRunJobs("run-retry")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, JobStatusCancelled, jobs[0].Status)
}

func TestManager_CancelRun_QueueEntryAlreadyAbsent(t *testing.T) {
	manager, store, _ := newQueueManager(t, scriptmodule.NewInMemoryQueueStore())

	run := sampleRun("run-absent", "tenant-abc")
	run.Status = RunStatusRunning
	require.NoError(t, store.CreateRun(run))
	job := sampleJob("job-absent", "run-absent", "dev-alpha")
	job.Status = JobStatusRunning
	job.ExecutionID = "exec-absent" // never queued
	require.NoError(t, store.CreateJob(job))

	require.NoError(t, manager.CancelRun(context.Background(), "run-absent"))

	jobs, err := store.ListRunJobs("run-absent")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, JobStatusCancelled, jobs[0].Status)
	got, err := store.GetRun("run-absent")
	require.NoError(t, err)
	assert.Equal(t, RunStatusCancelled, got.Status)
}

func TestRunStoreSQL_MigratesScriptVersionColumns(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "runs.db"))
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })

	_, err = db.Exec(`CREATE TABLE script_runs (
    run_id TEXT NOT NULL PRIMARY KEY, tenant_id TEXT NOT NULL, created_by TEXT, created_at DATETIME NOT NULL,
    status TEXT NOT NULL, filter_json TEXT, script_ref TEXT, inline_content TEXT, shell TEXT,
    job_count INTEGER DEFAULT 0, completed_jobs INTEGER DEFAULT 0, failed_jobs INTEGER DEFAULT 0,
    kind TEXT NOT NULL DEFAULT 'script', action_json TEXT);`)
	require.NoError(t, err)
	_, err = db.Exec(`CREATE TABLE script_run_jobs (
    job_id TEXT NOT NULL PRIMARY KEY, run_id TEXT NOT NULL, device_id TEXT NOT NULL, execution_id TEXT,
    status TEXT NOT NULL, created_at DATETIME NOT NULL, completed_at DATETIME, output TEXT, stderr TEXT,
    exit_code INTEGER, result_code TEXT, dispatched_at DATETIME);`)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO script_runs (run_id, tenant_id, created_at, status) VALUES ('old-run', 't', ?, 'completed')`, time.Now().UTC())
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO script_run_jobs (job_id, run_id, device_id, status, created_at) VALUES ('old-job', 'old-run', 'dev', 'completed', ?)`, time.Now().UTC())
	require.NoError(t, err)

	store := NewRunStoreSQL(db)
	require.NoError(t, store.Init(context.Background()))

	runCols, err := store.tableColumns("script_runs")
	require.NoError(t, err)
	for _, c := range []string{"script_version", "script_hash", "script_version_requested"} {
		assert.True(t, runCols[c], "script_runs has %s", c)
	}
	jobCols, err := store.tableColumns("script_run_jobs")
	require.NoError(t, err)
	for _, c := range []string{"script_version", "script_hash"} {
		assert.True(t, jobCols[c], "script_run_jobs has %s", c)
	}
	assert.False(t, jobCols["script_version_requested"])

	old, err := store.GetRun("old-run")
	require.NoError(t, err)
	assert.Empty(t, old.ScriptVersion)
	assert.Empty(t, old.ScriptHash)
	assert.Empty(t, old.ScriptVersionRequested)
	oldJobs, err := store.ListRunJobs("old-run")
	require.NoError(t, err)
	require.Len(t, oldJobs, 1)
	assert.Empty(t, oldJobs[0].ScriptVersion)
	assert.Empty(t, oldJobs[0].ScriptHash)

	run := sampleRun("new-run", "t")
	run.ScriptVersion, run.ScriptHash, run.ScriptVersionRequested = "1.2.0", "sha256:abc", "1.x"
	require.NoError(t, store.CreateRun(run))
	job := sampleJob("new-job", "new-run", "dev-2")
	job.ScriptVersion, job.ScriptHash = "1.2.0", "sha256:abc"
	require.NoError(t, store.CreateJob(job))

	got, err := store.GetRun("new-run")
	require.NoError(t, err)
	assert.Equal(t, "1.2.0", got.ScriptVersion)
	assert.Equal(t, "sha256:abc", got.ScriptHash)
	assert.Equal(t, "1.x", got.ScriptVersionRequested)
	listed, err := store.ListRuns("t", 10, 0)
	require.NoError(t, err)
	var listedNew *RunRecord
	for _, r := range listed {
		if r.RunID == "new-run" {
			listedNew = r
		}
	}
	require.NotNil(t, listedNew)
	assert.Equal(t, "1.2.0", listedNew.ScriptVersion)
	assert.Equal(t, "sha256:abc", listedNew.ScriptHash)
	assert.Equal(t, "1.x", listedNew.ScriptVersionRequested)
	jobs, err := store.ListRunJobs("new-run")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	assert.Equal(t, "1.2.0", jobs[0].ScriptVersion)
	assert.Equal(t, "sha256:abc", jobs[0].ScriptHash)

	require.NoError(t, store.Init(context.Background()), "a second Init is a no-op")
	again, err := store.GetRun("new-run")
	require.NoError(t, err)
	assert.Equal(t, "1.2.0", again.ScriptVersion)
}

func TestRunAndJobRecord_ScriptVersionJSONFieldNames(t *testing.T) {
	decode := func(v interface{}) map[string]interface{} {
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		var out map[string]interface{}
		require.NoError(t, json.Unmarshal(raw, &out))
		return out
	}

	run := decode(RunRecord{ScriptVersion: "1.2.0", ScriptHash: "sha256:abc", ScriptVersionRequested: "1.x"})
	assert.Equal(t, "1.2.0", run["script_version"])
	assert.Equal(t, "sha256:abc", run["script_hash"])
	assert.Equal(t, "1.x", run["script_version_requested"])

	job := decode(JobRecord{ScriptVersion: "1.2.0", ScriptHash: "sha256:abc"})
	assert.Equal(t, "1.2.0", job["script_version"])
	assert.Equal(t, "sha256:abc", job["script_hash"])

	for _, key := range []string{"script_version", "script_hash", "script_version_requested"} {
		assert.NotContains(t, decode(RunRecord{}), key, "an unset field is omitted from a run")
		assert.NotContains(t, decode(JobRecord{}), key, "an unset field is omitted from a job")
	}
}

func newFileRunStore(t *testing.T) (*RunStoreSQL, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "runs.db")
	store, err := NewRunStoreSQLFromDSN("file:" + path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store, path
}

func TestNewRunStoreSQLFromDSN_BusyTimeoutOnEveryPooledConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	store, _ := newFileRunStore(t)

	conns := make([]*sql.Conn, 0, 4)
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	for range 4 {
		c, err := store.db.Conn(ctx)
		require.NoError(t, err)
		conns = append(conns, c)
	}
	for i, c := range conns {
		var busyTimeout int
		require.NoError(t, c.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout))
		assert.Equal(t, int(sqlitefile.LockWait.Milliseconds()), busyTimeout, "pooled connection %d", i)
	}
}

func TestRunStoreSQL_WriteWaitsForWriteLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	store, path := newFileRunStore(t)
	require.NoError(t, store.Init(ctx))

	other, err := sql.Open("sqlite", "file:"+path)
	require.NoError(t, err)
	defer func() { _ = other.Close() }()
	holder, err := other.Conn(ctx)
	require.NoError(t, err)
	defer func() { _ = holder.Close() }()
	_, err = holder.ExecContext(ctx, "BEGIN IMMEDIATE")
	require.NoError(t, err)
	locked := true
	defer func() {
		if locked {
			_, _ = holder.ExecContext(context.Background(), "ROLLBACK")
		}
	}()

	const writers = 8
	ids := make([]string, writers)
	errs := make([]error, writers)
	done := make(chan struct{})
	var wg sync.WaitGroup
	for i := range writers {
		ids[i] = fmt.Sprintf("run-lock-%d", i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = store.CreateRun(sampleRun(ids[i], "tenant-lock"))
		}()
	}
	go func() { wg.Wait(); close(done) }()

	allWaiting := assert.Eventually(t, func() bool { return store.db.Stats().InUse == writers },
		10*time.Second, 10*time.Millisecond, "every writer must hold a pooled connection while it waits for the lock")
	if allWaiting {
		time.Sleep(200 * time.Millisecond)
		assert.Equal(t, writers, store.db.Stats().InUse, "writers must still be waiting while the lock is held")
	}
	_, err = holder.ExecContext(ctx, "ROLLBACK")
	locked = err != nil
	require.NoError(t, err)

	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("writers did not finish within the deadline")
	}
	for i, err := range errs {
		assert.NoError(t, err, "writer %d", i)
	}

	runs, err := store.ListRuns("", 100, 0)
	require.NoError(t, err)
	got := make([]string, 0, len(runs))
	for _, r := range runs {
		got = append(got, r.RunID)
	}
	assert.ElementsMatch(t, ids, got)
}

// TestManager_RecordJobRejected verifies that a script job whose execute_script
// the steward refused ends failed with result code "rejected", exit code 1 and
// the controller text that names the reason, and that the run advances.
func TestManager_RecordJobRejected(t *testing.T) {
	manager, store := newTestManager(t)

	run := sampleRun("run-rej-1", "tenant-abc")
	run.Status = RunStatusRunning
	run.JobCount = 1
	require.NoError(t, store.CreateRun(run))
	require.NoError(t, store.CreateJob(sampleJob("job-rej-1", "run-rej-1", "dev-a")))

	require.NoError(t, manager.RecordJobRejected(context.Background(), "run-rej-1", "job-rej-1", "exec-rej-1", "unauthenticated"))

	jobs, err := manager.ListRunJobs(context.Background(), "run-rej-1")
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	job := jobs[0]
	assert.Equal(t, JobStatusFailed, job.Status)
	assert.Equal(t, ResultCodeRejected, job.ResultCode)
	assert.Equal(t, 1, job.ExitCode)
	assert.Equal(t, "rejected by steward: unauthenticated", job.Stderr)
	assert.Equal(t, "exec-rej-1", job.ExecutionID)
	assert.Equal(t, "rejected by steward: unauthenticated", JobResultDetail(job),
		"the API's result_detail names the reason")

	got, err := store.GetRun("run-rej-1")
	require.NoError(t, err)
	assert.Equal(t, RunStatusFailed, got.Status)
	assert.Equal(t, 1, got.FailedJobs)

	err = manager.RecordJobRejected(context.Background(), "run-rej-1", "job-rej-1", "exec-rej-1", "unauthenticated")
	var terminal *scriptmodule.JobAlreadyTerminalError
	require.ErrorAs(t, err, &terminal, "a closed job is not recorded again")
}

// TestRejectedDetail_NamesOnlyAKnownReason verifies that the rejected text names
// only a code of the closed rejection set, both when it is written and when the
// API reads it back.
func TestRejectedDetail_NamesOnlyAKnownReason(t *testing.T) {
	assert.Equal(t, "rejected by steward: wrong_steward", RejectedDetail("wrong_steward"))
	assert.Equal(t, "rejected by steward: invalid_command", RejectedDetail("<script>steward text"))
	assert.Equal(t, "rejected by steward: invalid_command", RejectedDetail(""))
	assert.Equal(t, "rejected by steward", ResultCodeDetail(ResultCodeRejected))

	stored := &JobRecord{ResultCode: ResultCodeRejected, Stderr: "rejected by steward: stale_timestamp"}
	assert.Equal(t, "rejected by steward: stale_timestamp", JobResultDetail(stored))

	notACode := &JobRecord{ResultCode: ResultCodeRejected, Stderr: "rejected by steward: anything a steward wrote"}
	assert.Equal(t, "rejected by steward", JobResultDetail(notACode), "stored text outside the closed set is never echoed")

	other := &JobRecord{ResultCode: ResultCodeRefused, Stderr: "rejected by steward: unauthenticated"}
	assert.Equal(t, "refused: locked down", JobResultDetail(other))
	assert.Empty(t, JobResultDetail(&JobRecord{Stderr: "script stderr"}), "a script result carries no controller text")
	assert.Empty(t, JobResultDetail(nil))
}
