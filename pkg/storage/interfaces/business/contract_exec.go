// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package business

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ScriptRunStoreContract verifies a ScriptRunStore round-trips runs, jobs and
// grants (Issue #4528). IDs are unique per call, so the store need not be empty.
func ScriptRunStoreContract(t *testing.T, store ScriptRunStore) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	runID := "run-" + suffix
	tenant := "tenant-" + suffix
	created := time.Now().UTC().Truncate(time.Millisecond)

	_, err := store.GetRun(ctx, runID)
	require.ErrorIs(t, err, ErrScriptRunNotFound, "a missing run reports ErrScriptRunNotFound")

	require.NoError(t, store.CreateRun(ctx, &ScriptRun{
		RunID: runID, TenantID: tenant, CreatedBy: "admin", CreatedAt: created, Status: "pending",
		FilterJSON: []byte(`{"IDs":["steward-1"]}`), InlineContent: "hostname", Shell: "powershell", JobCount: 2,
	}))
	got, err := store.GetRun(ctx, runID)
	require.NoError(t, err)
	assert.Equal(t, tenant, got.TenantID)
	assert.Equal(t, "admin", got.CreatedBy)
	assert.True(t, created.Equal(got.CreatedAt), "created_at round-trips")
	assert.Equal(t, "hostname", got.InlineContent)
	assert.Equal(t, "powershell", got.Shell)
	assert.Equal(t, 2, got.JobCount)
	var filter struct{ IDs []string }
	require.NoError(t, json.Unmarshal(got.FilterJSON, &filter))
	assert.Equal(t, []string{"steward-1"}, filter.IDs, "the filter round-trips")
	assert.Equal(t, ScriptRunKindScript, got.Kind, "a run created without a kind reads back as script")
	assert.Empty(t, got.ActionJSON)
	assert.Empty(t, got.ScriptVersion, "a run created without a script version reads back empty")
	assert.Empty(t, got.ScriptHash)
	assert.Empty(t, got.ScriptVersionRequested)

	runs, err := store.ListRuns(ctx, tenant, 10, 0)
	require.NoError(t, err)
	require.Len(t, runs, 1)
	assert.Equal(t, runID, runs[0].RunID)
	contractScriptRunPages(t, store, suffix, created)

	for i, id := range []string{"job-a-" + suffix, "job-b-" + suffix} {
		require.NoError(t, store.CreateJob(ctx, &ScriptRunJob{
			JobID: id, RunID: runID, DeviceID: fmt.Sprintf("steward-%d", i), Status: "pending",
			CreatedAt: created.Add(time.Duration(i) * time.Second),
		}))
	}
	done := time.Now().UTC().Truncate(time.Millisecond)
	require.NoError(t, store.UpdateJobStatus(ctx, "job-a-"+suffix, "running", "exec-a", nil))
	changedA, err := store.UpdateJobResult(ctx, "job-a-"+suffix, "completed", "", "out", "err", 0, &done)
	require.NoError(t, err)
	assert.True(t, changedA)
	changedB, err := store.UpdateJobResult(ctx, "job-b-"+suffix, "failed", "exec-b", "", "boom", 3, &done)
	require.NoError(t, err)
	assert.True(t, changedB)

	jobs, err := store.ListRunJobs(ctx, runID)
	require.NoError(t, err)
	require.Len(t, jobs, 2)
	assert.Equal(t, "job-a-"+suffix, jobs[0].JobID, "jobs are ordered oldest first")
	assert.Equal(t, "completed", jobs[0].Status)
	assert.Equal(t, "exec-a", jobs[0].ExecutionID, "an empty executionID keeps the stored one")
	assert.Equal(t, "out", jobs[0].Output)
	require.NotNil(t, jobs[0].CompletedAt)
	assert.Equal(t, 3, jobs[1].ExitCode)
	assert.Equal(t, "boom", jobs[1].Stderr)
	for _, j := range jobs {
		assert.Empty(t, j.ScriptVersion, "a job created without a script version reads back empty")
		assert.Empty(t, j.ScriptHash)
	}

	require.NoError(t, store.UpdateRunCounts(ctx, runID, 1, 1))
	require.NoError(t, store.UpdateRunStatus(ctx, runID, "failed"))
	got, err = store.GetRun(ctx, runID)
	require.NoError(t, err)
	assert.Equal(t, "failed", got.Status)
	assert.Equal(t, 1, got.CompletedJobs)
	assert.Equal(t, 1, got.FailedJobs)

	execID := "grant-exec-" + suffix
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant, ExecutionID: execID, Scope: []string{"config:read"},
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
	}))
	g, err := store.LookupGrant(ctx, "steward-0", execID)
	require.NoError(t, err)
	assert.Equal(t, []string{"config:read"}, g.Scope)
	_, err = store.LookupGrant(ctx, "other-device", execID)
	assert.ErrorIs(t, err, ErrExecutionGrantNotFound, "a grant is bound to its device")
	require.NoError(t, store.EndGrant(ctx, "other-device", execID))
	_, err = store.LookupGrant(ctx, "steward-0", execID)
	assert.NoError(t, err, "ending another device's grant leaves it valid")
	require.NoError(t, store.EndGrant(ctx, "steward-0", execID))
	_, err = store.LookupGrant(ctx, "steward-0", execID)
	assert.ErrorIs(t, err, ErrExecutionGrantConsumed)

	// A completed, cancelled or swept run's grant is never revived by a re-create.
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant, ExecutionID: execID, Scope: []string{"config:write"},
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour), MaxLifetime: time.Hour,
	}))
	_, err = store.LookupGrant(ctx, "steward-0", execID)
	assert.ErrorIs(t, err, ErrExecutionGrantConsumed, "a re-create never clears an EndGrant end")
	require.NoError(t, store.EndGrantAfterFailedSend(ctx, "steward-0", execID))
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant, ExecutionID: execID, Scope: []string{"config:read"},
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour), MaxLifetime: time.Hour,
	}))
	_, err = store.LookupGrant(ctx, "steward-0", execID)
	assert.ErrorIs(t, err, ErrExecutionGrantConsumed, "a failed-send end after an EndGrant end does not make it revivable")

	t.Run("grant re-create", func(t *testing.T) { grantRecreateContract(t, store, tenant) })
	t.Run("open script jobs", func(t *testing.T) { openScriptJobsContract(t, store, tenant) })
	t.Run("unfinished runs", func(t *testing.T) { unfinishedRunsContract(t, store, tenant, suffix) })
	t.Run("grant origin", func(t *testing.T) { grantOriginContract(t, store, tenant, suffix) })

	expiredID := "grant-expired-" + suffix
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant, ExecutionID: expiredID, Scope: []string{},
		CreatedAt: time.Now().UTC().Add(-2 * time.Hour), ExpiresAt: time.Now().UTC().Add(-time.Hour),
	}))
	_, err = store.LookupGrant(ctx, "steward-0", expiredID)
	assert.ErrorIs(t, err, ErrExecutionGrantNotFound, "an expired grant is not found")

	verTenant := "tenant-ver-" + suffix
	verRunID := "ver-run-" + suffix
	verNow := time.Now().UTC().Truncate(time.Millisecond)
	verHash := "sha256:" + suffix

	require.NoError(t, store.CreateRun(ctx, &ScriptRun{
		RunID: verRunID, TenantID: verTenant, CreatedAt: verNow, Status: "pending", Kind: ScriptRunKindScript, JobCount: 1,
		ScriptVersion: "1.2.0", ScriptHash: verHash, ScriptVersionRequested: "1.x",
		WorkflowExecutionID: "exec-" + suffix, WorkflowName: "script-run-probe",
	}))
	verGot, err := store.GetRun(ctx, verRunID)
	require.NoError(t, err)
	assert.Equal(t, "exec-"+suffix, verGot.WorkflowExecutionID, "the workflow execution that started the run reads back")
	assert.Equal(t, "script-run-probe", verGot.WorkflowName)
	assert.Equal(t, "1.2.0", verGot.ScriptVersion)
	assert.Equal(t, verHash, verGot.ScriptHash)
	assert.Equal(t, "1.x", verGot.ScriptVersionRequested)
	verRuns, err := store.ListRuns(ctx, verTenant, 10, 0)
	require.NoError(t, err)
	require.Len(t, verRuns, 1)
	assert.Equal(t, "1.2.0", verRuns[0].ScriptVersion)
	assert.Equal(t, verHash, verRuns[0].ScriptHash)
	assert.Equal(t, "1.x", verRuns[0].ScriptVersionRequested)
	assert.Equal(t, "exec-"+suffix, verRuns[0].WorkflowExecutionID)

	require.NoError(t, store.CreateJob(ctx, &ScriptRunJob{
		JobID: "ver-job-" + suffix, RunID: verRunID, DeviceID: "steward-ver-" + suffix, Status: "pending", CreatedAt: verNow,
		ScriptVersion: "1.2.0", ScriptHash: verHash,
	}))
	verJobs, err := store.ListRunJobs(ctx, verRunID)
	require.NoError(t, err)
	require.Len(t, verJobs, 1)
	assert.Equal(t, "1.2.0", verJobs[0].ScriptVersion)
	assert.Equal(t, verHash, verJobs[0].ScriptHash)

	verActionRun := "ver-arun-" + suffix
	require.NoError(t, store.CreateRun(ctx, &ScriptRun{
		RunID: verActionRun, TenantID: tenant, CreatedAt: verNow, Status: "running",
		Kind: ScriptRunKindStewardAction, JobCount: 1,
	}))
	require.NoError(t, store.CreateJob(ctx, &ScriptRunJob{
		JobID: "ver-ajob-" + suffix, RunID: verActionRun, DeviceID: "steward-ver-a-" + suffix, Status: "pending",
		CreatedAt: verNow.Add(-time.Hour), ScriptVersion: "2.0.0", ScriptHash: verHash,
	}))
	verStale, err := store.ListStaleActionJobs(ctx, verNow, verNow)
	require.NoError(t, err)
	var verFound *ScriptRunJob
	for _, j := range verStale {
		if j.JobID == "ver-ajob-"+suffix {
			verFound = j
		}
	}
	require.NotNil(t, verFound, "the stale listing returns the job")
	assert.Equal(t, "2.0.0", verFound.ScriptVersion)
	assert.Equal(t, verHash, verFound.ScriptHash)
	closed, err := store.UpdateJobResult(ctx, "ver-ajob-"+suffix, "completed", "", "", "", 0, &verNow)
	require.NoError(t, err)
	assert.True(t, closed, "the contract leaves no stale job behind")

	t.Run("signature kind", func(t *testing.T) { signatureKindContract(t, store, suffix) })
	t.Run("steward action kind", func(t *testing.T) { stewardActionContract(t, store) })
	t.Run("terminal job is not rewritten", func(t *testing.T) { terminalJobContract(t, store) })
}

// signatureKindContract checks that the signature kind of a run round-trips through
// GetRun and ListRuns, and that a run created without one reads back empty.
func signatureKindContract(t *testing.T, store ScriptRunStore, suffix string) {
	ctx := context.Background()
	tenant := "tenant-sigkind-" + suffix
	created := time.Now().UTC().Truncate(time.Millisecond)
	kinds := map[string]string{
		"sigkind-passkey-" + suffix:     RunSignatureKindPasskey,
		"sigkind-certificate-" + suffix: RunSignatureKindCertificate,
		"sigkind-none-" + suffix:        "",
	}
	i := 0
	for runID, kind := range kinds {
		i++
		require.NoError(t, store.CreateRun(ctx, &ScriptRun{
			RunID: runID, TenantID: tenant, CreatedBy: "alice", CreatedAt: created.Add(time.Duration(i) * time.Second),
			Status: "pending", Kind: ScriptRunKindScript, JobCount: 1, SignatureKind: kind,
		}))
		got, err := store.GetRun(ctx, runID)
		require.NoError(t, err)
		assert.Equal(t, kind, got.SignatureKind, "GetRun reads back the signature kind of %s", runID)
	}
	listed, err := store.ListRuns(ctx, tenant, 10, 0)
	require.NoError(t, err)
	require.Len(t, listed, len(kinds))
	for _, r := range listed {
		assert.Equal(t, kinds[r.RunID], r.SignatureKind, "ListRuns reads back the signature kind of %s", r.RunID)
	}
}

// unfinishedRunsContract proves ListUnfinishedRuns lists a running run of any kind
// only when it has jobs and every one is closed, and a pending one only when it is
// old and has no open job.
func unfinishedRunsContract(t *testing.T, store ScriptRunStore, tenant, suffix string) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	created := now
	run := func(name, status, kind string, jobStatuses ...string) string {
		runID := "unfinished-" + name + "-" + suffix
		require.NoError(t, store.CreateRun(ctx, &ScriptRun{RunID: runID, TenantID: tenant, CreatedAt: created, Status: status, Kind: kind}))
		for i, jobStatus := range jobStatuses {
			require.NoError(t, store.CreateJob(ctx, &ScriptRunJob{
				JobID: fmt.Sprintf("%s-job-%d", runID, i), RunID: runID, DeviceID: "steward-0", Status: jobStatus, CreatedAt: now,
			}))
		}
		return runID
	}
	unfinished := []string{
		run("script", "running", ScriptRunKindScript, "completed", "failed", "cancelled", "expired", "no_result"),
		run("action", "running", ScriptRunKindStewardAction, "expired"),
	}
	others := []string{
		run("open", "running", ScriptRunKindScript, "completed", "pending"),
		run("dispatched", "running", ScriptRunKindStewardAction, "dispatched"),
		run("nojobs", "running", ScriptRunKindScript),
		run("queueing", "pending", ScriptRunKindScript, "cancelled"),
		run("finished", "completed", ScriptRunKindScript, "completed"),
	}
	created = now.Add(-time.Hour)
	unfinished = append(unfinished, run("stopped", "pending", ScriptRunKindScript, "cancelled"),
		run("stopped-early", "pending", ScriptRunKindScript))
	others = append(others, run("stopped-open", "pending", ScriptRunKindScript, "pending"))
	listed, err := store.ListUnfinishedRuns(ctx, now.Add(-time.Minute))
	require.NoError(t, err)
	assert.Subset(t, listed, unfinished)
	for _, runID := range others {
		assert.NotContains(t, listed, runID)
	}

	finishRunContract(t, store, unfinished[0])
	closedJobContract(t, store, unfinished[1])
}

// finishRunContract proves FinishRun ends an open run once.
func finishRunContract(t *testing.T, store ScriptRunStore, runID string) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, store.FinishRun(ctx, runID, "cancelled"))
	require.NoError(t, store.FinishRun(ctx, runID, "completed"))
	got, err := store.GetRun(ctx, runID)
	require.NoError(t, err)
	assert.Equal(t, "cancelled", got.Status, "a finished run keeps its status")
}

// closedJobContract proves UpdateJobStatus leaves the closed job of runID as it is.
func closedJobContract(t *testing.T, store ScriptRunStore, runID string) {
	t.Helper()
	ctx, now := context.Background(), time.Now().UTC()
	ended := runID + "-job-0"
	require.NoError(t, store.UpdateJobStatus(ctx, ended, "cancelled", "exec-late", &now))
	job := findRunJob(t, store, runID, ended)
	assert.Equal(t, "expired", job.Status, "a closed job keeps its status")
	assert.Empty(t, job.ExecutionID)
	assert.Nil(t, job.CompletedAt)
}

// openScriptJobsContract proves the send stamp, unsent close (see
// sendStampContract) and retry execution compare-and-sets, and that
// ListOpenScriptJobs returns only the open jobs of script runs, inline command
// and library script alike.
func openScriptJobsContract(t *testing.T, store ScriptRunStore, tenant string) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Now().UTC().Truncate(time.Millisecond)
	old := now.Add(-time.Hour)
	scriptRun, actionRun, libraryRun := "open-script-"+suffix, "open-action-"+suffix, "open-library-"+suffix
	for _, r := range []*ScriptRun{
		{RunID: scriptRun, InlineContent: "echo open"},
		{RunID: actionRun, Kind: ScriptRunKindStewardAction},
		{RunID: libraryRun, Kind: ScriptRunKindScript, ScriptRef: "library-script-" + suffix},
	} {
		r.TenantID, r.CreatedAt, r.Status = tenant, old, "running"
		require.NoError(t, store.CreateRun(ctx, r))
	}
	job := func(id, runID, executionID string, created time.Time) string {
		jobID := id + "-" + suffix
		require.NoError(t, store.CreateJob(ctx, &ScriptRunJob{
			JobID: jobID, RunID: runID, DeviceID: "steward-0", ExecutionID: executionID,
			Status: "pending", CreatedAt: created,
		}))
		return jobID
	}
	open := job("open", scriptRun, "exec-open-"+suffix, old)
	terminal := job("terminal", scriptRun, "exec-terminal-"+suffix, old)
	young := job("young", scriptRun, "exec-young-"+suffix, now)
	noExecution := job("noexec", scriptRun, "", old)
	action := job("action", actionRun, "exec-action-"+suffix, old)
	library := job("library", libraryRun, "exec-library-"+suffix, old)
	completedAt := now
	require.NoError(t, store.UpdateJobStatus(ctx, terminal, "completed", "", &completedAt))
	unsent := job("unsent", scriptRun, "exec-unsent-"+suffix, old)

	sendStampContract(t, store, scriptRun, open, unsent, terminal)

	retryExecutionContract(t, store, scriptRun, open, terminal, suffix)

	listed, err := store.ListOpenScriptJobs(ctx, now.Add(-time.Minute))
	require.NoError(t, err)
	ids := map[string]bool{}
	for _, j := range listed {
		ids[j.JobID] = true
	}
	assert.True(t, ids[open], "a stamped pending job is still open")
	assert.True(t, ids[library], "a library script job is listed")
	for _, excluded := range []string{terminal, young, noExecution, action, unsent} {
		assert.False(t, ids[excluded], "job %s is not listed", excluded)
	}
}

// retryExecutionContract proves SetJobExecution rewrites the execution id of a
// pending job only.
func retryExecutionContract(t *testing.T, store ScriptRunStore, runID, open, terminal, suffix string) {
	t.Helper()
	ctx := context.Background()
	retry := "exec-retry-" + suffix
	changed, err := store.SetJobExecution(ctx, open, retry)
	require.NoError(t, err)
	assert.True(t, changed)
	assert.Equal(t, retry, findRunJob(t, store, runID, open).ExecutionID)
	assert.Equal(t, "pending", findRunJob(t, store, runID, open).Status)

	before := findRunJob(t, store, runID, terminal).ExecutionID
	changed, err = store.SetJobExecution(ctx, terminal, retry)
	require.NoError(t, err)
	assert.False(t, changed, "a terminal job is not rewritten")
	assert.Equal(t, before, findRunJob(t, store, runID, terminal).ExecutionID)
}

// sendStampContract proves only the first send stamps a pending job, that a
// stamp is cleared only by its own time, and that ExpireUnsentJob closes only a
// pending job without a stamp. It leaves open stamped and pending.
func sendStampContract(t *testing.T, store ScriptRunStore, runID, open, unsent, terminal string) {
	t.Helper()
	at := time.Now().UTC().Truncate(time.Microsecond)
	apiAccessContract(t, store, runID, open, terminal)
	firstSendStampContract(t, store, runID, open, at)
	unsentCloseContract(t, store, runID, open, unsent, terminal, at)
}

// assertJobCAS runs one job compare-and-set and checks whether it changed the row.
func assertJobCAS(t *testing.T, want bool, msg string, op func(context.Context, string, time.Time) (bool, error), jobID string, at time.Time) {
	t.Helper()
	changed, err := op(context.Background(), jobID, at)
	require.NoError(t, err)
	assert.Equal(t, want, changed, msg)
}

func findRunJob(t *testing.T, store ScriptRunStore, runID, jobID string) *ScriptRunJob {
	t.Helper()
	jobs, err := store.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	for _, j := range jobs {
		if j.JobID == jobID {
			return j
		}
	}
	require.Fail(t, "job not found", jobID)
	return nil
}

func firstSendStampContract(t *testing.T, store ScriptRunStore, runID, open string, at time.Time) {
	t.Helper()
	later := at.Add(time.Second)
	assertJobCAS(t, true, "the first send stamps", store.StampJobSent, open, at)
	assertJobCAS(t, false, "a later send does not", store.StampJobSent, open, later)
	stamped := findRunJob(t, store, runID, open)
	assert.Equal(t, "pending", stamped.Status, "a stamp leaves the status")
	require.NotNil(t, stamped.DispatchedAt)
	assert.True(t, at.Equal(*stamped.DispatchedAt))

	assertJobCAS(t, false, "another time clears nothing", store.ClearJobSent, open, later)
	assertJobCAS(t, true, "the stamp's own time clears it", store.ClearJobSent, open, at)
	assert.Nil(t, findRunJob(t, store, runID, open).DispatchedAt)
	assertJobCAS(t, true, "a cleared job is stamped again", store.StampJobSent, open, later)
}

// apiAccessContract proves that a job records its last two withheld commands,
// that only the latest one is restored, and that a result is marked withheld
// only when the command that reported it is one of them.
func apiAccessContract(t *testing.T, store ScriptRunStore, runID, open, terminal string) {
	t.Helper()
	cas := func(op func(context.Context, string, string) (bool, error), commandID string) func(context.Context, string, time.Time) (bool, error) {
		return func(ctx context.Context, jobID string, _ time.Time) (bool, error) { return op(ctx, jobID, commandID) }
	}
	record := func(commandID string) func(context.Context, string, time.Time) (bool, error) {
		return cas(store.RecordJobWithheldCommand, commandID)
	}
	restore := func(commandID string) func(context.Context, string, time.Time) (bool, error) {
		return cas(store.RestoreJobWithheldCommand, commandID)
	}
	settledWithheld := func(reporting string) bool {
		assertJobCAS(t, true, "a pending job is settled", cas(store.SettleJobAPIAccess, reporting), open, time.Time{})
		return findRunJob(t, store, runID, open).APIAccessWithheld
	}
	assert.False(t, findRunJob(t, store, runID, open).APIAccessWithheld)
	assert.False(t, settledWithheld(""), "no command recorded: an empty reporting command matches nothing")
	assert.False(t, settledWithheld("cmd-a"), "no command recorded")

	assertJobCAS(t, true, "a withheld command is recorded", record("cmd-a"), open, time.Time{})
	assertJobCAS(t, false, "the same command again changes nothing", record("cmd-a"), open, time.Time{})
	assertJobCAS(t, true, "a later withheld command is recorded", record("cmd-b"), open, time.Time{})
	assert.True(t, settledWithheld("cmd-a"), "the previous withheld command still matches")
	assert.True(t, settledWithheld("cmd-b"), "the latest withheld command matches")
	assert.False(t, settledWithheld("cmd-other"), "a command with access matches neither")
	assert.False(t, settledWithheld(""), "a command that did not run matches neither")

	assertJobCAS(t, false, "only the latest command is restored", restore("cmd-a"), open, time.Time{})
	assertJobCAS(t, false, "an empty command restores nothing", restore(""), open, time.Time{})
	assertJobCAS(t, true, "the latest command is restored", restore("cmd-b"), open, time.Time{})
	assert.False(t, settledWithheld("cmd-b"), "a restored command no longer matches")
	assert.True(t, settledWithheld("cmd-a"), "the command it replaced is the latest again")

	assertJobCAS(t, true, "a second withheld command is recorded", record("cmd-b"), open, time.Time{})
	assertJobCAS(t, true, "a third withheld command is recorded", record("cmd-c"), open, time.Time{})
	assert.False(t, settledWithheld("cmd-a"), "a third withheld command drops the first")
	assert.True(t, settledWithheld("cmd-b"), "the second still matches")
	assertJobCAS(t, true, "the third command, not sent, is restored", restore("cmd-c"), open, time.Time{})
	assert.True(t, settledWithheld("cmd-b"), "the command the unsent one replaced is the latest again")
	assert.False(t, settledWithheld("cmd-c"), "the unsent command no longer matches")
	assert.False(t, settledWithheld("cmd-a"), "the undo does not restore the older of the two commands kept before the attempt")

	assertJobCAS(t, false, "a terminal job records nothing", record("cmd-c"), terminal, time.Time{})
	assertJobCAS(t, false, "a terminal job is not settled", cas(store.SettleJobAPIAccess, "cmd-c"), terminal, time.Time{})
	assert.False(t, findRunJob(t, store, runID, terminal).APIAccessWithheld)
	assertJobCAS(t, false, "a missing job records nothing", record("cmd-d"), runID+"-missing", time.Time{})

	assert.False(t, settledWithheld(""), "the open job is left unmarked")
}

func unsentCloseContract(t *testing.T, store ScriptRunStore, runID, open, unsent, terminal string, at time.Time) {
	t.Helper()
	const detail = "closed unsent"
	expire := func(ctx context.Context, jobID string, at time.Time) (bool, error) {
		return store.ExpireUnsentJob(ctx, jobID, detail, at)
	}
	assertJobCAS(t, false, "a stamped job is not closed as unsent", expire, open, at)
	assertJobCAS(t, false, "a terminal job is not stamped", store.StampJobSent, terminal, at)
	assertJobCAS(t, false, "a terminal job is not closed", expire, terminal, at)
	done := findRunJob(t, store, runID, terminal)
	assert.Nil(t, done.DispatchedAt)
	assert.Equal(t, "completed", done.Status)

	assertJobCAS(t, true, "an unsent pending job is closed", expire, unsent, at)
	closed := findRunJob(t, store, runID, unsent)
	assert.Equal(t, "expired", closed.Status)
	assert.Equal(t, "expired", closed.ResultCode)
	assert.Equal(t, detail, closed.Stderr)
	require.NotNil(t, closed.CompletedAt)
	assert.True(t, at.Equal(*closed.CompletedAt))
	assertJobCAS(t, false, "a closed job is not closed again", expire, unsent, at.Add(time.Second))
}

// grantRecreateContract proves a grant lives for one run: a re-create of a valid
// grant keeps its creation, expiry, tenant and device and only narrows its scope; an expired grant stays
// expired; and only a grant ended by a failed send is revived, never past its
// first creation + MaxLifetime, with the scope and tenant of the re-create.
func grantRecreateContract(t *testing.T, store ScriptRunStore, tenant string) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Now().UTC().Truncate(time.Millisecond)

	liveID := "grant-live-" + suffix
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant, ExecutionID: liveID, Scope: []string{"config:read"},
		CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute), MaxLifetime: time.Hour,
	}))
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant, ExecutionID: liveID, Scope: []string{"config:read", "config:write"},
		CreatedAt: now.Add(5 * time.Minute), ExpiresAt: now.Add(50 * time.Minute), MaxLifetime: time.Hour,
	}))
	g, err := store.LookupGrant(ctx, "steward-0", liveID)
	require.NoError(t, err)
	assert.WithinDuration(t, now, g.CreatedAt, time.Second, "a re-create keeps the first created_at")
	assert.WithinDuration(t, now.Add(10*time.Minute), g.ExpiresAt, time.Second, "a re-create never extends a valid grant")
	assert.Equal(t, []string{"config:read"}, g.Scope, "a re-create never widens a live grant's scope")

	// A re-create of a live grant with a narrower scope narrows it: the re-send's
	// scope was decided again at its dispatch.
	narrowLiveID := "grant-live-narrow-" + suffix
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant, ExecutionID: narrowLiveID, Scope: []string{"config:read", "config:list"},
		CreatedAt: now, ExpiresAt: now.Add(10 * time.Minute), MaxLifetime: time.Hour,
	}))
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant + "-moved", ExecutionID: narrowLiveID, Scope: []string{"config:list", "config:write"},
		CreatedAt: now.Add(time.Minute), ExpiresAt: now.Add(50 * time.Minute), MaxLifetime: time.Hour,
	}))
	g, err = store.LookupGrant(ctx, "steward-0", narrowLiveID)
	require.NoError(t, err)
	assert.Equal(t, []string{"config:list"}, g.Scope, "a live grant is narrowed to old ∩ new, never widened")
	assert.Equal(t, tenant, g.TenantID, "a live grant keeps its tenant")
	assert.WithinDuration(t, now.Add(10*time.Minute), g.ExpiresAt, time.Second, "and its expiry")
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-1", TenantID: tenant, ExecutionID: narrowLiveID, Scope: []string{},
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), MaxLifetime: time.Hour,
	}))
	g, err = store.LookupGrant(ctx, "steward-0", narrowLiveID)
	require.NoError(t, err)
	assert.Equal(t, []string{"config:list"}, g.Scope, "another device never narrows the grant")

	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-1", TenantID: tenant, ExecutionID: liveID, Scope: []string{"config:read"},
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), MaxLifetime: time.Hour,
	}))
	_, err = store.LookupGrant(ctx, "steward-1", liveID)
	assert.ErrorIs(t, err, ErrExecutionGrantNotFound, "a re-create never moves a grant to another device")
	_, err = store.LookupGrant(ctx, "steward-0", liveID)
	assert.NoError(t, err, "the grant stays with its device")

	expiredID := "grant-lapsed-" + suffix
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant, ExecutionID: expiredID, Scope: []string{},
		CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour), MaxLifetime: 3 * time.Hour,
	}))
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant, ExecutionID: expiredID, Scope: []string{},
		CreatedAt: now, ExpiresAt: now.Add(time.Hour), MaxLifetime: 3 * time.Hour,
	}))
	_, err = store.LookupGrant(ctx, "steward-0", expiredID)
	assert.ErrorIs(t, err, ErrExecutionGrantNotFound, "a re-create never revives an expired grant")

	// A failed send ends the grant revivably; the revival keeps the first
	// created_at and is capped at first created_at + MaxLifetime.
	sendID := "grant-send-" + suffix
	first := now.Add(-55 * time.Minute)
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant, ExecutionID: sendID, Scope: []string{"config:read"},
		CreatedAt: first, ExpiresAt: now.Add(time.Minute), MaxLifetime: time.Hour,
	}))
	require.NoError(t, store.EndGrantAfterFailedSend(ctx, "other-device", sendID))
	_, err = store.LookupGrant(ctx, "steward-0", sendID)
	require.NoError(t, err, "another device cannot end the grant")
	require.NoError(t, store.EndGrantAfterFailedSend(ctx, "steward-0", sendID))
	_, err = store.LookupGrant(ctx, "steward-0", sendID)
	assert.ErrorIs(t, err, ErrExecutionGrantConsumed, "a failed send ends the grant")
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant, ExecutionID: sendID, Scope: []string{"config:read"},
		CreatedAt: now, ExpiresAt: now.Add(30 * time.Minute), MaxLifetime: time.Hour,
	}))
	g, err = store.LookupGrant(ctx, "steward-0", sendID)
	require.NoError(t, err, "the re-send of a failed send revives the grant")
	assert.WithinDuration(t, first, g.CreatedAt, time.Second, "the revival keeps the first created_at")
	assert.WithinDuration(t, first.Add(time.Hour), g.ExpiresAt, time.Second, "the revival never passes first created_at + MaxLifetime")

	// The re-send carries the scope decided at its dispatch: the revival takes it
	// and its tenant, so a list narrowed between the sends reaches the grant.
	narrowID := "grant-send-narrow-" + suffix
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant, ExecutionID: narrowID, Scope: []string{"config:read", "config:write"},
		CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute), MaxLifetime: time.Hour,
	}))
	require.NoError(t, store.EndGrantAfterFailedSend(ctx, "steward-0", narrowID))
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant + "-moved", ExecutionID: narrowID, Scope: []string{"config:read"},
		CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute), MaxLifetime: time.Hour,
	}))
	g, err = store.LookupGrant(ctx, "steward-0", narrowID)
	require.NoError(t, err)
	assert.Equal(t, []string{"config:read"}, g.Scope, "a revival rewrites the scope")
	assert.Equal(t, tenant+"-moved", g.TenantID, "a revival rewrites the tenant")

	// A revival within the cap takes the new expiry.
	shortID := "grant-send-short-" + suffix
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant, ExecutionID: shortID, Scope: []string{"config:read"},
		CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(4 * time.Minute), MaxLifetime: time.Hour,
	}))
	require.NoError(t, store.EndGrantAfterFailedSend(ctx, "steward-0", shortID))
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant, ExecutionID: shortID, Scope: []string{"config:read"},
		CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute), MaxLifetime: time.Hour,
	}))
	g, err = store.LookupGrant(ctx, "steward-0", shortID)
	require.NoError(t, err)
	assert.WithinDuration(t, now.Add(5*time.Minute), g.ExpiresAt, time.Second)

	// After the revived run completes, the grant is gone for good.
	require.NoError(t, store.EndGrant(ctx, "steward-0", shortID))
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant, ExecutionID: shortID, Scope: []string{"config:read"},
		CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute), MaxLifetime: time.Hour,
	}))
	_, err = store.LookupGrant(ctx, "steward-0", shortID)
	assert.ErrorIs(t, err, ErrExecutionGrantConsumed, "a completion end is never revived")
}

// terminalJobContract proves a result write is a compare-and-set on a
// non-terminal job: a job already completed, failed, cancelled, expired or
// no_result reports changed == false and its row is left untouched, while a
// pending or dispatched job is updated.
func terminalJobContract(t *testing.T, store ScriptRunStore) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Now().UTC().Truncate(time.Millisecond)
	runID := "term-run-" + suffix
	require.NoError(t, store.CreateRun(ctx, &ScriptRun{
		RunID: runID, TenantID: "tenant-term-" + suffix, CreatedAt: now, Status: "running",
		Kind: ScriptRunKindScript, JobCount: 7,
	}))

	terminal := []string{"completed", "failed", "cancelled", "expired", "no_result"}
	open := []string{"pending", "dispatched"}
	for i, status := range append(append([]string{}, terminal...), open...) {
		require.NoError(t, store.CreateJob(ctx, &ScriptRunJob{
			JobID: "term-" + status + "-" + suffix, RunID: runID, DeviceID: fmt.Sprintf("steward-%d", i),
			Status: status, CreatedAt: now.Add(time.Duration(i) * time.Second),
		}))
	}
	before, err := store.ListRunJobs(ctx, runID)
	require.NoError(t, err)
	snapshot := map[string]ScriptRunJob{}
	for _, j := range before {
		snapshot[j.JobID] = *j
	}

	done := now.Add(time.Minute)
	for _, status := range terminal {
		id := "term-" + status + "-" + suffix
		changed, err := store.UpdateJobResult(ctx, id, "completed", "late-exec", "late out", "late err", 9, &done)
		require.NoError(t, err)
		assert.False(t, changed, "UpdateJobResult must not change a %s job", status)
		changed, err = store.UpdateJobResultCode(ctx, id, "ok")
		require.NoError(t, err)
		assert.False(t, changed, "UpdateJobResultCode must not change a %s job", status)
	}
	after, err := store.ListRunJobs(ctx, runID)
	require.NoError(t, err)
	for _, j := range after {
		if snap := snapshot[j.JobID]; snap.Status == "pending" || snap.Status == "dispatched" {
			continue
		}
		assert.Equal(t, snapshot[j.JobID], *j, "terminal job %s must be untouched", j.JobID)
	}

	for _, status := range open {
		id := "term-" + status + "-" + suffix
		changed, err := store.UpdateJobResultCode(ctx, id, "ok")
		require.NoError(t, err)
		assert.True(t, changed, "UpdateJobResultCode updates a %s job", status)
		changed, err = store.UpdateJobResult(ctx, id, "completed", "", "out", "", 0, &done)
		require.NoError(t, err)
		assert.True(t, changed, "UpdateJobResult updates a %s job", status)
	}
}

// stewardActionContract covers the steward-action fields, the stale-job
// listing and the compare-and-set expiry (Issue #4625).
func stewardActionContract(t *testing.T, store ScriptRunStore) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	tenant := "tenant-action-" + suffix
	now := time.Now().UTC().Truncate(time.Millisecond)
	actionJSON := `{"verb":"service.restart","target_kind":"service","target_name":"spooler","parameters":{}}`

	require.NoError(t, store.CreateRun(ctx, &ScriptRun{
		RunID: "arun-" + suffix, TenantID: tenant, CreatedBy: "admin", CreatedAt: now, Status: "running",
		Kind: ScriptRunKindStewardAction, ActionJSON: []byte(actionJSON), JobCount: 1,
	}))
	got, err := store.GetRun(ctx, "arun-"+suffix)
	require.NoError(t, err)
	assert.Equal(t, ScriptRunKindStewardAction, got.Kind)
	assert.JSONEq(t, actionJSON, string(got.ActionJSON), "the action round-trips")

	// A script run in the same store: stale listing must never return its jobs.
	require.NoError(t, store.CreateRun(ctx, &ScriptRun{
		RunID: "srun-" + suffix, TenantID: tenant, CreatedAt: now, Status: "running", Kind: ScriptRunKindScript, JobCount: 1,
	}))
	scriptRun, err := store.GetRun(ctx, "srun-"+suffix)
	require.NoError(t, err)
	assert.Equal(t, ScriptRunKindScript, scriptRun.Kind)

	old := now.Add(-10 * time.Minute)
	mk := func(run, id, status string, created time.Time) {
		require.NoError(t, store.CreateJob(ctx, &ScriptRunJob{
			JobID: id + "-" + suffix, RunID: run + "-" + suffix, DeviceID: "dev-" + id + "-" + suffix,
			Status: status, CreatedAt: created,
		}))
	}
	mk("arun", "pending-old", "pending", old)
	mk("arun", "pending-fresh", "pending", now)
	mk("arun", "dispatched-old", "pending", old)
	mk("arun", "dispatched-fresh", "pending", old)
	mk("arun", "done", "pending", old)
	mk("srun", "script-old", "pending", old)

	dispatchedAt := now.Add(-5 * time.Minute)
	changed, err := store.MarkJobDispatched(ctx, "dispatched-old-"+suffix, dispatchedAt)
	require.NoError(t, err)
	assert.True(t, changed)
	changed, err = store.MarkJobDispatched(ctx, "dispatched-old-"+suffix, now)
	require.NoError(t, err)
	assert.False(t, changed, "only a pending job can be marked dispatched")
	changed, err = store.MarkJobDispatched(ctx, "dispatched-fresh-"+suffix, now)
	require.NoError(t, err)
	assert.True(t, changed)

	completed := now
	changed, err = store.UpdateJobResultCode(ctx, "done-"+suffix, "ok")
	require.NoError(t, err)
	assert.True(t, changed, "a pending job takes a result code")
	changed, err = store.UpdateJobResult(ctx, "done-"+suffix, "completed", "", "", "", 0, &completed)
	require.NoError(t, err)
	assert.True(t, changed, "a pending job takes a result")

	jobs, err := store.ListRunJobs(ctx, "arun-"+suffix)
	require.NoError(t, err)
	byID := map[string]*ScriptRunJob{}
	for _, j := range jobs {
		byID[j.JobID] = j
	}
	assert.Equal(t, "ok", byID["done-"+suffix].ResultCode, "the result code round-trips")
	require.NotNil(t, byID["dispatched-old-"+suffix].DispatchedAt)
	assert.True(t, dispatchedAt.Equal(*byID["dispatched-old-"+suffix].DispatchedAt), "dispatched_at round-trips")
	assert.Equal(t, "dispatched", byID["dispatched-old-"+suffix].Status)
	assert.Nil(t, byID["pending-old-"+suffix].DispatchedAt)

	stale, err := store.ListStaleActionJobs(ctx, now.Add(-time.Minute), now.Add(-time.Minute))
	require.NoError(t, err)
	var staleIDs []string
	for _, j := range stale {
		if j.RunID == "arun-"+suffix || j.RunID == "srun-"+suffix {
			staleIDs = append(staleIDs, j.JobID)
		}
	}
	assert.ElementsMatch(t, []string{"pending-old-" + suffix, "dispatched-old-" + suffix}, staleIDs,
		"stale = pending past its TTL and dispatched past its bound; not fresh, completed or script jobs")

	t.Run("concurrent expiry has exactly one winner", func(t *testing.T) {
		concurrentExpiryContract(t, store, "arun-"+suffix, "pending-old-"+suffix)
	})
	t.Run("expiry from a named status", func(t *testing.T) {
		expiryFromStatusContract(t, store, "arun-"+suffix, "dispatched-old-"+suffix, now)
	})
}

// concurrentExpiryContract expires one pending job from several callers at once:
// exactly one of them changes the row.
func concurrentExpiryContract(t *testing.T, store ScriptRunStore, runID, jobID string) {
	t.Helper()
	ctx := context.Background()
	const callers = 8
	var wins atomic.Int32
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := store.ExpireJobIfStatus(ctx, jobID, "pending", "expired", "", time.Now().UTC())
			if err != nil {
				errs <- err
				return
			}
			if ok {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	assert.Equal(t, int32(1), wins.Load(), "exactly one caller changes the row")

	job := findRunJob(t, store, runID, jobID)
	assert.Equal(t, "expired", job.Status)
	assert.Equal(t, "expired", job.ResultCode)
	assert.NotNil(t, job.CompletedAt)
}

// expiryFromStatusContract closes a dispatched job, after which no job of its run
// is stale: a status mismatch changes nothing, and the detail is stored.
func expiryFromStatusContract(t *testing.T, store ScriptRunStore, runID, jobID string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	ok, err := store.ExpireJobIfStatus(ctx, jobID, "pending", "expired", "", time.Now().UTC())
	require.NoError(t, err)
	assert.False(t, ok, "a status mismatch changes nothing")
	ok, err = store.ExpireJobIfStatus(ctx, jobID, "dispatched", "no_result", "why", time.Now().UTC())
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "why", findRunJob(t, store, runID, jobID).Stderr, "the detail is stored as stderr")

	stale, err := store.ListStaleActionJobs(ctx, now.Add(-time.Minute), now.Add(-time.Minute))
	require.NoError(t, err)
	for _, j := range stale {
		assert.NotEqual(t, runID, j.RunID, "expired jobs are no longer stale")
	}
}

// requeueContract drives RequeueStale over entries that share one de-duplication
// hash. An entry is dispatched before the next one of its device is enqueued, so a
// device can hold several identical ones.
type requeueContract struct {
	store  ExecutionQueueStore
	suffix string
	now    time.Time
}

// staleAt is a dispatch time the pass calls stale; the cutoff is 5 minutes ago.
func (c requeueContract) staleAt() time.Time { return c.now.Add(-10 * time.Minute) }

func (c requeueContract) enqueue(t *testing.T, device, exec string, expires time.Time) {
	t.Helper()
	require.NoError(t, c.store.Enqueue(context.Background(), &ExecutionQueueEntry{
		ExecutionID: exec + "-" + c.suffix, DeviceID: device + "-" + c.suffix, ParamHash: "same",
		State: ExecutionQueueStateQueued, QueuedAt: c.staleAt(), ExpiresAt: expires, Payload: []byte(`{}`),
	}))
}

func (c requeueContract) dispatch(t *testing.T, device, exec string, expires, at time.Time) {
	t.Helper()
	c.enqueue(t, device, exec, expires)
	_, err := c.store.Dequeue(context.Background(), device+"-"+c.suffix, at)
	require.NoError(t, err)
}

func (c requeueContract) pass() (int, error) {
	return c.store.RequeueStale(context.Background(), c.now.Add(-5*time.Minute), c.now)
}

func (c requeueContract) assertState(t *testing.T, exec, want, msg string) {
	t.Helper()
	assert.Equal(t, want, c.state(t, exec), "%s: %s", exec, msg)
}

func (c requeueContract) state(t *testing.T, exec string) string {
	t.Helper()
	e, err := c.store.Get(context.Background(), exec+"-"+c.suffix)
	require.NoError(t, err)
	return e.State
}

// collision proves that a stale entry whose device already has an identical queued
// entry stays dispatched and holds back no other entry.
func (c requeueContract) collision(t *testing.T) {
	later := c.now.Add(time.Hour)
	c.dispatch(t, "dev-collide", "sent", later, c.staleAt())
	c.enqueue(t, "dev-collide", "waiting", later)
	c.dispatch(t, "dev-twins", "twin-1", later, c.staleAt())
	c.dispatch(t, "dev-twins", "twin-2", later, c.staleAt())
	c.dispatch(t, "dev-alone", "alone", later, c.staleAt())

	n, err := c.pass()
	require.NoError(t, err, "an identical queued entry is not a failure")
	assert.GreaterOrEqual(t, n, 2)
	c.assertState(t, "sent", ExecutionQueueStateDispatched, "an identical entry is queued")
	c.assertState(t, "waiting", ExecutionQueueStateQueued, "untouched")
	c.assertState(t, "alone", ExecutionQueueStateQueued, "another device's stale entry is re-queued")
	assert.ElementsMatch(t, []string{ExecutionQueueStateQueued, ExecutionQueueStateDispatched},
		[]string{c.state(t, "twin-1"), c.state(t, "twin-2")}, "one of two identical stale entries is re-queued")

	require.NoError(t, c.store.Cancel(context.Background(), "dev-collide-"+c.suffix, "waiting-"+c.suffix))
	_, err = c.pass()
	require.NoError(t, err)
	c.assertState(t, "sent", ExecutionQueueStateQueued, "re-queued once the key is free")
}

// overdue proves that a stale entry past its expiry expires, also when an identical
// one is queued, and that an entry that is not stale is left to report.
func (c requeueContract) overdue(t *testing.T) {
	c.dispatch(t, "dev-overdue", "overdue", c.now.Add(-time.Minute), c.staleAt())
	c.enqueue(t, "dev-overdue", "overdue-waiting", c.now.Add(time.Hour))
	c.dispatch(t, "dev-running", "running", c.now.Add(-30*time.Second), c.now.Add(-time.Minute))

	_, err := c.pass()
	require.NoError(t, err)
	c.assertState(t, "overdue", ExecutionQueueStateExpired, "past its expiry")
	c.assertState(t, "overdue-waiting", ExecutionQueueStateQueued, "untouched")
	c.assertState(t, "running", ExecutionQueueStateDispatched, "it may still report")
}

// concurrent runs the pass on several nodes at once over pairs of identical stale
// entries: every call succeeds and one entry of each pair is queued.
func (c requeueContract) concurrent(t *testing.T) {
	const devices, callers = 10, 6
	for i := 0; i < devices; i++ {
		device := fmt.Sprintf("dev-requeue-%d", i)
		c.dispatch(t, device, device+"-a", c.now.Add(time.Hour), c.staleAt())
		c.dispatch(t, device, device+"-b", c.now.Add(time.Hour), c.staleAt())
	}
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.pass()
			assert.NoError(t, err)
		}()
	}
	wg.Wait()
	for i := 0; i < devices; i++ {
		device := fmt.Sprintf("dev-requeue-%d", i)
		assert.ElementsMatch(t, []string{ExecutionQueueStateQueued, ExecutionQueueStateDispatched},
			[]string{c.state(t, device+"-a"), c.state(t, device+"-b")}, device)
	}
}

// ExecutionQueueStoreContract verifies an ExecutionQueueStore's state machine
// and its multi-node claim guarantee (Issue #4528). Device IDs are unique per
// call, so the store need not be empty.
func ExecutionQueueStoreContract(t *testing.T, store ExecutionQueueStore) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	now := time.Now().UTC().Truncate(time.Millisecond)

	entry := func(device, exec, hash string, expires time.Time) *ExecutionQueueEntry {
		return &ExecutionQueueEntry{
			ExecutionID: exec, DeviceID: device, ParamHash: hash, State: ExecutionQueueStateQueued,
			QueuedAt: now, ExpiresAt: expires, Payload: []byte(fmt.Sprintf(`{"execution_id":%q}`, exec)),
		}
	}

	t.Run("alternate hash", func(t *testing.T) {
		executionQueueAlternateHashContract(t, store, "dev-alt-"+suffix, now)
	})
	t.Run("concurrent enqueue in both forms", func(t *testing.T) {
		executionQueueBothFormsContract(t, store, "dev-forms-"+suffix, now)
	})

	t.Run("lifecycle", func(t *testing.T) {
		dev := "dev-life-" + suffix
		require.NoError(t, store.Enqueue(ctx, entry(dev, "e1-"+suffix, "h1", now.Add(time.Hour))))
		err := store.Enqueue(ctx, entry(dev, "e1dup-"+suffix, "h1", now.Add(time.Hour)))
		require.ErrorIs(t, err, ErrDuplicateQueuedExecution, "same device+hash while queued is a duplicate")
		require.NoError(t, store.Enqueue(ctx, entry(dev, "e2-"+suffix, "h2", now.Add(-time.Minute))))

		active, err := store.List(ctx, dev)
		require.NoError(t, err)
		assert.Len(t, active, 2)

		got, err := store.Dequeue(ctx, dev, now)
		require.NoError(t, err)
		require.Len(t, got, 1, "the expired entry is not dispatched")
		assert.Equal(t, "e1-"+suffix, got[0].ExecutionID)
		assert.Equal(t, ExecutionQueueStateDispatched, got[0].State)
		require.NotNil(t, got[0].DispatchedAt)
		assert.JSONEq(t, fmt.Sprintf(`{"execution_id":%q}`, "e1-"+suffix), string(got[0].Payload), "payload round-trips")

		again, err := store.Dequeue(ctx, dev, now.Add(time.Second))
		require.NoError(t, err)
		require.Len(t, again, 1, "dispatched-unacknowledged work is returned for re-dispatch")
		assert.True(t, now.Equal(*again[0].DispatchedAt), "re-dispatch keeps the original dispatch time")

		require.NoError(t, store.Enqueue(ctx, entry(dev, "e1b-"+suffix, "h1", now.Add(time.Hour))),
			"a hash is free again once its entry left the queued state")

		require.NoError(t, store.AcknowledgeCompletion(ctx, "e1-"+suffix, dev, ExecutionQueueStateCompleted, now))
		err = store.AcknowledgeCompletion(ctx, "e1-"+suffix, dev, ExecutionQueueStateCompleted, now)
		assert.ErrorIs(t, err, ErrExecutionQueueEntryNotFound, "a completed entry cannot be acknowledged twice")
		assert.Error(t, store.AcknowledgeCompletion(ctx, "e1b-"+suffix, dev, ExecutionQueueStateQueued, now),
			"only completed or failed are valid completion states")

		require.NoError(t, store.Cancel(ctx, dev, "e1b-"+suffix))
		assert.ErrorIs(t, store.Cancel(ctx, dev, "e1b-"+suffix), ErrExecutionQueueEntryNotFound)

		active, err = store.List(ctx, dev)
		require.NoError(t, err)
		assert.Empty(t, active)
	})

	t.Run("get", func(t *testing.T) {
		dev := "dev-get-" + suffix
		require.NoError(t, store.Enqueue(ctx, entry(dev, "g1-"+suffix, "h1", now.Add(time.Hour))))
		require.NoError(t, store.Enqueue(ctx, entry(dev, "g2-"+suffix, "h2", now.Add(-time.Minute))))
		_, err := store.CleanupExpired(ctx, now)
		require.NoError(t, err)

		queued, err := store.Get(ctx, "g1-"+suffix)
		require.NoError(t, err)
		assert.Equal(t, ExecutionQueueStateQueued, queued.State)
		assert.Equal(t, dev, queued.DeviceID)
		assert.JSONEq(t, fmt.Sprintf(`{"execution_id":%q}`, "g1-"+suffix), string(queued.Payload))

		expired, err := store.Get(ctx, "g2-"+suffix)
		require.NoError(t, err, "a terminal entry is still readable")
		assert.Equal(t, ExecutionQueueStateExpired, expired.State)

		_, err = store.Get(ctx, "missing-"+suffix)
		assert.ErrorIs(t, err, ErrExecutionQueueEntryNotFound)
	})

	t.Run("maintenance", func(t *testing.T) {
		dev := "dev-maint-" + suffix
		require.NoError(t, store.Enqueue(ctx, entry(dev, "m1-"+suffix, "h1", now.Add(time.Hour))))
		// m2 has already expired when the dequeue below runs, so it is never dispatched.
		require.NoError(t, store.Enqueue(ctx, entry(dev, "m2-"+suffix, "h2", now.Add(-20*time.Minute))))
		_, err := store.Dequeue(ctx, dev, now.Add(-10*time.Minute))
		require.NoError(t, err)

		n, err := store.RequeueStale(ctx, now.Add(-5*time.Minute), now)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, n, 1, "a dispatch older than the cutoff is re-queued")
		active, err := store.List(ctx, dev)
		require.NoError(t, err)
		require.Len(t, active, 1)
		assert.Equal(t, ExecutionQueueStateQueued, active[0].State)
		assert.Nil(t, active[0].DispatchedAt)

		require.NoError(t, store.Enqueue(ctx, entry(dev, "m3-"+suffix, "h3", now.Add(-time.Second))))
		_, err = store.CleanupExpired(ctx, now)
		require.NoError(t, err)
		active, err = store.List(ctx, dev)
		require.NoError(t, err)
		for _, e := range active {
			assert.NotEqual(t, "m3-"+suffix, e.ExecutionID, "an expired queued entry leaves the active set")
		}

		stats, err := store.GetStats(ctx)
		require.NoError(t, err)
		assert.GreaterOrEqual(t, stats.DeviceQueueDepths[dev], 1)
		assert.GreaterOrEqual(t, stats.CountsByState[ExecutionQueueStateExpired], 1)
	})

	requeue := requeueContract{store: store, suffix: suffix, now: now}
	t.Run("stale requeue with an identical queued entry", requeue.collision)
	t.Run("stale requeue past the expiry", requeue.overdue)
	t.Run("concurrent stale requeue", requeue.concurrent)

	t.Run("concurrent dequeue claims each entry once", func(t *testing.T) {
		dev := "dev-race-" + suffix
		const entries, callers = 20, 6
		for i := 0; i < entries; i++ {
			require.NoError(t, store.Enqueue(ctx, entry(dev, fmt.Sprintf("r%d-%s", i, suffix), fmt.Sprintf("h%d", i), now.Add(time.Hour))))
		}
		var mu sync.Mutex
		claimedBy := map[string]int{}
		var wg sync.WaitGroup
		errs := make(chan error, callers)
		for c := 0; c < callers; c++ {
			wg.Add(1)
			go func(c int) {
				defer wg.Done()
				callerNow := now.Add(time.Duration(c+1) * time.Millisecond)
				got, err := store.Dequeue(ctx, dev, callerNow)
				if err != nil {
					errs <- err
					return
				}
				mu.Lock()
				defer mu.Unlock()
				for _, e := range got {
					// Only entries this caller moved to dispatched carry its own time.
					if e.DispatchedAt != nil && e.DispatchedAt.Equal(callerNow) {
						claimedBy[e.ExecutionID]++
					}
				}
			}(c)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			require.NoError(t, err)
		}
		assert.Len(t, claimedBy, entries, "every queued entry is claimed")
		for id, n := range claimedBy {
			assert.Equal(t, 1, n, "entry %s claimed by more than one caller", id)
		}
	})
}

// grantOriginContract: a grant keeps the origin of the run it was first created for;
// a re-create (a re-send, or a revival after a failed send) never changes it, and a
// grant created with no origin reads back the zero origin, which is not known.
func grantOriginContract(t *testing.T, store ScriptRunStore, tenant, suffix string) {
	ctx := context.Background()
	origin := RunOrigin{Kind: RunOriginTrigger, ID: "trig-" + suffix, Tenant: tenant, Owner: "owner-" + suffix}
	execID := "grant-origin-" + suffix
	create := func(o RunOrigin) {
		require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
			DeviceID: "steward-0", TenantID: tenant, ExecutionID: execID, Scope: []string{"config:read"},
			CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour), MaxLifetime: time.Hour, Origin: o,
		}))
	}
	create(origin)
	g, err := store.LookupGrant(ctx, "steward-0", execID)
	require.NoError(t, err)
	assert.Equal(t, origin, g.Origin)

	other := RunOrigin{Kind: RunOriginPerson, ID: "someone-else"}
	create(other)
	g, err = store.LookupGrant(ctx, "steward-0", execID)
	require.NoError(t, err)
	assert.Equal(t, origin, g.Origin, "a re-send keeps the origin")

	require.NoError(t, store.EndGrantAfterFailedSend(ctx, "steward-0", execID))
	create(other)
	g, err = store.LookupGrant(ctx, "steward-0", execID)
	require.NoError(t, err)
	assert.Equal(t, origin, g.Origin, "a revival keeps the origin")

	noneID := "grant-no-origin-" + suffix
	require.NoError(t, store.CreateExecutionGrant(ctx, &ExecutionGrant{
		DeviceID: "steward-0", TenantID: tenant, ExecutionID: noneID, Scope: []string{"config:read"},
		CreatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC().Add(time.Hour),
	}))
	g, err = store.LookupGrant(ctx, "steward-0", noneID)
	require.NoError(t, err)
	assert.False(t, g.Origin.Known())
}

// queuedContractEntry is a queued entry whose execution ID is unique within dev.
func queuedContractEntry(dev, exec, hash, alternate string, now time.Time) *ExecutionQueueEntry {
	return &ExecutionQueueEntry{
		ExecutionID: dev + "-" + exec, DeviceID: dev, ParamHash: hash, AlternateParamHash: alternate,
		State: ExecutionQueueStateQueued, QueuedAt: now, ExpiresAt: now.Add(time.Hour), Payload: []byte(`{}`),
	}
}

func executionQueueAlternateHashContract(t *testing.T, store ExecutionQueueStore, dev string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, store.Enqueue(ctx, queuedContractEntry(dev, "first", "plain", "", now)))

	err := store.Enqueue(ctx, queuedContractEntry(dev, "second", "keyed", "plain", now))
	require.ErrorIs(t, err, ErrDuplicateQueuedExecution)
	active, err := store.List(ctx, dev)
	require.NoError(t, err)
	require.Len(t, active, 1, "a refused entry is not stored")
	assert.Equal(t, dev+"-first", active[0].ExecutionID)

	other := dev + "-other"
	require.NoError(t, store.Enqueue(ctx, queuedContractEntry(other, "second", "keyed", "plain", now)),
		"another device's entry does not refuse")

	_, err = store.Dequeue(ctx, dev, now)
	require.NoError(t, err)
	require.NoError(t, store.Enqueue(ctx, queuedContractEntry(dev, "third", "keyed", "plain", now)),
		"an entry that is no longer queued does not refuse")
}

func executionQueueBothFormsContract(t *testing.T, store ExecutionQueueStore, devPrefix string, now time.Time) {
	t.Helper()
	ctx := context.Background()
	const rounds, callers = 25, 8
	for round := 0; round < rounds; round++ {
		dev := fmt.Sprintf("%s-%d", devPrefix, round)
		start := make(chan struct{})
		errs := make([]error, callers)
		var wg sync.WaitGroup
		for c := 0; c < callers; c++ {
			hash, alternate := "plain", "keyed"
			if c%2 == 1 {
				hash, alternate = alternate, hash
			}
			e := queuedContractEntry(dev, fmt.Sprintf("c%d", c), hash, alternate, now)
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				errs[c] = store.Enqueue(ctx, e)
			}()
		}
		close(start)
		wg.Wait()

		winners := 0
		for _, err := range errs {
			if err == nil {
				winners++
				continue
			}
			require.ErrorIs(t, err, ErrDuplicateQueuedExecution, "round %d", round)
		}
		require.Equal(t, 1, winners, "round %d", round)
		active, err := store.List(ctx, dev)
		require.NoError(t, err)
		require.Len(t, active, 1, "round %d", round)
	}
}

// contractScriptRunPages checks that runs created at the same time keep one order, so a
// list read page by page holds each of them once.
func contractScriptRunPages(t *testing.T, store ScriptRunStore, suffix string, created time.Time) {
	t.Helper()
	ctx := context.Background()
	tenant := "pages-" + suffix
	for _, n := range []string{"2", "3", "1"} {
		require.NoError(t, store.CreateRun(ctx, &ScriptRun{RunID: "page-" + n + "-" + suffix, TenantID: tenant,
			CreatedBy: "admin", CreatedAt: created, Status: "pending", FilterJSON: []byte(`{}`), JobCount: 1}))
	}
	for offset, n := range []string{"3", "2", "1"} {
		page, err := store.ListRuns(ctx, tenant, 1, offset)
		require.NoError(t, err)
		require.Len(t, page, 1)
		assert.Equal(t, "page-"+n+"-"+suffix, page[0].RunID)
	}
}
