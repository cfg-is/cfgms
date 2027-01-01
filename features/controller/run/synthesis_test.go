// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// staticFleetQuery is a real FleetQuery implementation that returns a fixed set
// of StewardResults. Used in synthesis tests to avoid mocks.
type staticFleetQuery struct {
	results []fleet.StewardResult
}

func (q *staticFleetQuery) Search(_ context.Context, _ fleet.Filter) ([]fleet.StewardResult, error) {
	return q.results, nil
}

func (q *staticFleetQuery) Resolve(ctx context.Context, filter fleet.Filter) (fleet.Selection, error) {
	stewards, err := q.Search(ctx, filter)
	return fleet.Selection{Stewards: stewards}, err
}

func (q *staticFleetQuery) Count(_ context.Context, _ fleet.Filter) (int, error) {
	return len(q.results), nil
}

// newTestExecutionQueue creates a real ExecutionQueue backed by an InMemoryQueueStore.
func newTestExecutionQueue() *scriptmodule.ExecutionQueue {
	monitor := scriptmodule.NewExecutionMonitor()
	return scriptmodule.NewExecutionQueue(monitor, 0, nil, nil, 0)
}

// newTestSynthesisManager creates a Manager backed by an in-memory SQLite store.
func newTestSynthesisManager(t *testing.T) *Manager {
	t.Helper()
	store := newTestRunStore(t)
	return NewManager(store, nil)
}

// ---- SynthesizeCommandRun tests ---------------------------------------------

func TestSynthesizeCommandRun_TwoDevices_CreatesTwoJobs(t *testing.T) {
	ctx := context.Background()
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()

	fq := &staticFleetQuery{
		results: []fleet.StewardResult{
			{ID: "device-cmd-1", TenantID: "tenant-abc"},
			{ID: "device-cmd-2", TenantID: "tenant-abc"},
			{ID: "device-gone", TenantID: "tenant-abc", Status: "deregistered"}, // gets no job
		},
	}

	runID, err := SynthesizeCommandRun(
		ctx, manager, queue, fq,
		"tenant-abc", "user-1",
		fleet.Filter{},
		"#!/bin/bash\necho hello",
		scriptmodule.ShellBash,
		nil,
		nil,
		nil, "", time.Time{}, 0,
	)
	require.NoError(t, err)
	assert.NotEmpty(t, runID)

	run, err := manager.GetRun(ctx, runID)
	require.NoError(t, err)
	assert.Equal(t, RunStatusRunning, run.Status)
	assert.Equal(t, 2, run.JobCount)
	assert.Equal(t, "#!/bin/bash\necho hello", run.InlineContent)
	assert.Empty(t, run.ScriptRef, "script_ref must be empty for command runs")

	jobs, err := manager.ListRunJobs(ctx, runID)
	require.NoError(t, err)
	require.Len(t, jobs, 2)

	// Inline content must be stored in queue metadata
	for _, deviceID := range []string{"device-cmd-1", "device-cmd-2"} {
		queued := queue.PeekForDevice(deviceID)
		require.Len(t, queued, 1, "device %s must have one queued execution", deviceID)
		assert.Equal(t, "#!/bin/bash\necho hello",
			queued[0].Metadata["inline_script_content"],
			"inline content must be in queue metadata for device %s", deviceID)
		assert.Equal(t, runID, queued[0].Metadata["workflow_run_id"])
	}
}

func TestSynthesizeCommandRunForDevices_WebAuthnProofAndPerDeviceManifest(t *testing.T) {
	ctx := context.Background()
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()
	devices := []fleet.StewardResult{{ID: "dev-a", TenantID: "t"}, {ID: "dev-b", TenantID: "t"}}
	sig := &CommandSignature{
		WebAuthnAuthenticatorData: "YXV0aA==", WebAuthnClientDataJSON: "Y2xpZW50",
		WebAuthnSignature: "c2ln", WebAuthnCredentialID: "Y3JlZA==",
	}
	manifests := map[string]string{"dev-a": "manifest-a", "dev-b": "manifest-b"}

	_, err := SynthesizeCommandRunForDevices(ctx, manager, queue, devices, "t", "u", fleet.Filter{},
		"echo hi", scriptmodule.ShellBash, nil, sig, manifests, []string{"dev-a", "dev-b"}, "n1", time.Now().Add(time.Minute), 0)
	require.NoError(t, err)

	for _, id := range []string{"dev-a", "dev-b"} {
		queued := queue.PeekForDevice(id)
		require.Len(t, queued, 1)
		md := queued[0].Metadata
		assert.Equal(t, sig.WebAuthnAuthenticatorData, md["webauthn_authenticator_data"])
		assert.Equal(t, sig.WebAuthnClientDataJSON, md["webauthn_client_data_json"])
		assert.Equal(t, sig.WebAuthnSignature, md["webauthn_signature"])
		assert.Equal(t, sig.WebAuthnCredentialID, md["webauthn_credential_id"])
		assert.Equal(t, manifests[id], md["webauthn_manifest"])
		assert.Equal(t, []string{"dev-a", "dev-b"}, md["targets"])
	}
}

func TestSynthesizeCommandRunForDevices_RefusesPartialWebAuthnSet(t *testing.T) {
	ctx := context.Background()
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()
	devices := []fleet.StewardResult{{ID: "dev-a", TenantID: "t"}, {ID: "dev-b", TenantID: "t"}}
	exp := time.Now().Add(time.Minute)

	partial := &CommandSignature{WebAuthnAuthenticatorData: "YQ==", WebAuthnClientDataJSON: "Yg=="}
	_, err := SynthesizeCommandRunForDevices(ctx, manager, queue, devices, "t", "u", fleet.Filter{},
		"echo hi", scriptmodule.ShellBash, nil, partial, map[string]string{"dev-a": "m", "dev-b": "m"}, nil, "n", exp, 0)
	require.Error(t, err)

	full := &CommandSignature{WebAuthnAuthenticatorData: "YQ==", WebAuthnClientDataJSON: "Yg==", WebAuthnSignature: "Yw==", WebAuthnCredentialID: "ZA=="}
	_, err = SynthesizeCommandRunForDevices(ctx, manager, queue, devices, "t", "u", fleet.Filter{},
		"echo hi", scriptmodule.ShellBash, nil, full, map[string]string{"dev-a": "m"}, nil, "n", exp, 0)
	require.Error(t, err, "a device without a manifest must refuse the whole run")

	assert.Empty(t, queue.PeekForDevice("dev-a"))
	assert.Empty(t, queue.PeekForDevice("dev-b"))
}

func TestSynthesizeCommandRun_QueuedExecutionIDs_MatchJobRecords(t *testing.T) {
	ctx := context.Background()
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()

	fq := &staticFleetQuery{
		results: []fleet.StewardResult{
			{ID: "device-cmd-A", TenantID: "tenant-test"},
		},
	}

	runID, err := SynthesizeCommandRun(
		ctx, manager, queue, fq,
		"tenant-test", "user-cmd",
		fleet.Filter{},
		"echo test",
		scriptmodule.ShellBash,
		nil,
		nil,
		nil, "", time.Time{}, 0,
	)
	require.NoError(t, err)

	jobs, err := manager.ListRunJobs(ctx, runID)
	require.NoError(t, err)
	require.Len(t, jobs, 1)

	queued := queue.PeekForDevice("device-cmd-A")
	require.Len(t, queued, 1)

	assert.Equal(t, jobs[0].ExecutionID, queued[0].ExecutionID,
		"execution_id in queue must match the job record")
	assert.Equal(t, jobs[0].JobID, queued[0].Metadata["job_id"])
}

// ---- rollback tests ----------------------------------------------------------

// failingEnqueueStore embeds the real in-memory queue store and fails Enqueue on
// its failOn-th call (1-based).
type failingEnqueueStore struct {
	scriptmodule.QueueStore
	failOn int
	calls  int
}

func (s *failingEnqueueStore) Enqueue(entry *scriptmodule.QueueEntry) error {
	s.calls++
	if s.calls == s.failOn {
		return errors.New("injected enqueue failure")
	}
	return s.QueueStore.Enqueue(entry)
}

func newFailingQueue(failOn int) *scriptmodule.ExecutionQueue {
	store := &failingEnqueueStore{QueueStore: scriptmodule.NewInMemoryQueueStore(), failOn: failOn}
	return scriptmodule.NewExecutionQueue(scriptmodule.NewExecutionMonitor(), 0, store, nil, 0)
}

func rollbackDevices() []fleet.StewardResult {
	return []fleet.StewardResult{
		{ID: "device-001", TenantID: "t", DNAAttributes: map[string]string{"os.name": "linux"}},
		{ID: "device-002", TenantID: "t"},
	}
}

func assertRolledBack(t *testing.T, manager *Manager, queue *scriptmodule.ExecutionQueue, err error) {
	t.Helper()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "injected enqueue failure")

	runs, lerr := manager.store.ListRuns("t", 10, 0)
	require.NoError(t, lerr)
	require.Len(t, runs, 1)
	assert.Equal(t, RunStatusFailed, runs[0].Status)

	jobs, lerr := manager.ListRunJobs(context.Background(), runs[0].RunID)
	require.NoError(t, lerr)
	require.Len(t, jobs, 2)
	for _, j := range jobs {
		assert.Equal(t, JobStatusCancelled, j.Status)
	}
	assert.Empty(t, queue.PeekForDevice("device-001"), "first device's execution must be cancelled")
	assert.Empty(t, queue.PeekForDevice("device-002"))
}

func TestSynthesizeCommandRunForDevices_EnqueueFailure_RollsBack(t *testing.T) {
	manager := newTestSynthesisManager(t)
	queue := newFailingQueue(2)

	_, err := SynthesizeCommandRunForDevices(context.Background(), manager, queue, rollbackDevices(), "t", "u",
		fleet.Filter{}, "echo hi", scriptmodule.ShellBash, nil, nil, nil, nil, "", time.Time{}, 0)
	assertRolledBack(t, manager, queue, err)
}

func TestSynthesizeActionRunForDevices_EnqueueFailure_RollsBack(t *testing.T) {
	manager := newTestSynthesisManager(t)
	queue := newFailingQueue(2)
	sig := &CommandSignature{Algorithm: "ed25519", Value: "v", PublicKey: "k"}

	_, err := SynthesizeActionRunForDevices(context.Background(), manager, queue, rollbackDevices(), "t", "u",
		fleet.Filter{}, scriptmodule.StewardActionSpec{Verb: "stop", TargetKind: "service", TargetName: "svc"},
		sig, nil, "nonce", time.Now().Add(time.Hour))
	assertRolledBack(t, manager, queue, err)
}

// TestSynthesizeCommandRunForDevices_SetsQueuedTimeout verifies the requested
// timeout reaches QueuedExecution.Timeout (Issue #5393).
func TestSynthesizeCommandRunForDevices_SetsQueuedTimeout(t *testing.T) {
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()
	devices := []fleet.StewardResult{{ID: "dev-t", TenantID: "t"}}

	_, err := SynthesizeCommandRunForDevices(context.Background(), manager, queue, devices, "t", "u", fleet.Filter{},
		"echo hi", scriptmodule.ShellBash, nil, nil, nil, nil, "", time.Time{}, 170*time.Second)
	require.NoError(t, err)

	queued := queue.PeekForDevice("dev-t")
	require.Len(t, queued, 1)
	assert.Equal(t, 170*time.Second, queued[0].Timeout)
}

// ---- inline command de-duplication tests -------------------------------------

// startCommand starts an unsigned command run for tenant "t" on deviceIDs.
func startCommand(t *testing.T, manager *Manager, queue *scriptmodule.ExecutionQueue, text string,
	shell scriptmodule.ShellType, deviceIDs ...string) string {
	t.Helper()
	devices := make([]fleet.StewardResult, 0, len(deviceIDs))
	for _, id := range deviceIDs {
		devices = append(devices, fleet.StewardResult{ID: id, TenantID: "t"})
	}
	runID, err := SynthesizeCommandRunForDevices(context.Background(), manager, queue, devices, "t", "u", fleet.Filter{},
		text, shell, map[string]string{"key": "value"}, nil, nil, nil, "", time.Time{}, 0)
	require.NoError(t, err)
	return runID
}

// Two commands with different text are both delivered, each with its own text.
func TestSynthesizeCommandRunForDevices_DifferentTextBothReachTheDevice(t *testing.T) {
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()

	run1 := startCommand(t, manager, queue, "echo first", scriptmodule.ShellBash, "device-001")
	run2 := startCommand(t, manager, queue, "echo second", scriptmodule.ShellBash, "device-001")

	dequeued, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	require.Len(t, dequeued, 2)
	delivered := map[string]string{}
	for _, e := range dequeued {
		prepared, err := queue.PrepareExecutionForDevice(context.Background(), "device-001", "t", e)
		require.NoError(t, err)
		delivered[prepared.ExecutionID] = prepared.ScriptContent
	}
	assert.Equal(t, "echo first", delivered[onlyJob(t, manager, run1).ExecutionID])
	assert.Equal(t, "echo second", delivered[onlyJob(t, manager, run2).ExecutionID])
}

// The same text in two shells is two commands.
func TestSynthesizeCommandRunForDevices_DifferentShellBothQueued(t *testing.T) {
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()

	run1 := startCommand(t, manager, queue, "echo hi", scriptmodule.ShellBash, "device-001")
	run2 := startCommand(t, manager, queue, "echo hi", scriptmodule.ShellSh, "device-001")

	queued := queue.PeekForDevice("device-001")
	require.Len(t, queued, 2)
	shells := map[string]scriptmodule.ShellType{}
	for _, e := range queued {
		shells[e.ExecutionID] = e.Shell
	}
	assert.Equal(t, scriptmodule.ShellBash, shells[onlyJob(t, manager, run1).ExecutionID])
	assert.Equal(t, scriptmodule.ShellSh, shells[onlyJob(t, manager, run2).ExecutionID])
}

// A repeat of a queued command queues nothing and ends its job and run cancelled.
func TestSynthesizeCommandRunForDevices_IdenticalCommandEndsCancelled(t *testing.T) {
	ctx := context.Background()
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()

	run1 := startCommand(t, manager, queue, "echo hi", scriptmodule.ShellBash, "device-001")
	run2 := startCommand(t, manager, queue, "echo hi", scriptmodule.ShellBash, "device-001")

	job1 := onlyJob(t, manager, run1)
	queued := queue.PeekForDevice("device-001")
	require.Len(t, queued, 1)
	assert.Equal(t, job1.ExecutionID, queued[0].ExecutionID, "the queue keeps the first run's entry")

	job2 := onlyJob(t, manager, run2)
	assert.Equal(t, JobStatusCancelled, job2.Status)
	assert.Equal(t, ResultCodeDeduplicated, job2.ResultCode)
	assert.NotNil(t, job2.CompletedAt)
	rec2, err := manager.GetRun(ctx, run2)
	require.NoError(t, err)
	assert.Equal(t, RunStatusCancelled, rec2.Status)

	assert.Equal(t, JobStatusPending, job1.Status)
	rec1, err := manager.GetRun(ctx, run1)
	require.NoError(t, err)
	assert.Equal(t, RunStatusRunning, rec1.Status)
}

// A run de-duplicated on one device still runs and completes on the other.
func TestSynthesizeCommandRunForDevices_PartlyDeduplicatedRunFinishes(t *testing.T) {
	ctx := context.Background()
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()

	startCommand(t, manager, queue, "echo hi", scriptmodule.ShellBash, "device-a")
	run2 := startCommand(t, manager, queue, "echo hi", scriptmodule.ShellBash, "device-a", "device-b")

	rec2, err := manager.GetRun(ctx, run2)
	require.NoError(t, err)
	assert.Equal(t, RunStatusRunning, rec2.Status)

	jobs, err := manager.ListRunJobs(ctx, run2)
	require.NoError(t, err)
	require.Len(t, jobs, 2)
	byDevice := map[string]*JobRecord{}
	for _, j := range jobs {
		byDevice[j.DeviceID] = j
	}
	require.Contains(t, byDevice, "device-a")
	require.Contains(t, byDevice, "device-b")
	assert.Equal(t, JobStatusCancelled, byDevice["device-a"].Status)
	assert.Equal(t, ResultCodeDeduplicated, byDevice["device-a"].ResultCode)
	jobB := byDevice["device-b"]
	assert.Equal(t, JobStatusPending, jobB.Status)
	queuedB := queue.PeekForDevice("device-b")
	require.Len(t, queuedB, 1)
	assert.Equal(t, jobB.ExecutionID, queuedB[0].ExecutionID)

	require.NoError(t, manager.RecordJobResult(ctx, run2, jobB.JobID, jobB.ExecutionID, false, "out", "", 0))

	rec2, err = manager.GetRun(ctx, run2)
	require.NoError(t, err)
	assert.Equal(t, RunStatusCompleted, rec2.Status)
}

// Only the device, text, shell and parameters decide a duplicate: another
// operator, signature, nonce, target list or timeout is still a duplicate, and
// other parameters are a separate command.
func TestSynthesizeCommandRunForDevices_DuplicateIgnoresOperatorAndSignature(t *testing.T) {
	ctx := context.Background()
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()
	devices := []fleet.StewardResult{{ID: "device-001", TenantID: "t"}}
	params := map[string]string{"key": "value"}

	run1, err := SynthesizeCommandRunForDevices(ctx, manager, queue, devices, "t", "operator-1", fleet.Filter{},
		"echo hi", scriptmodule.ShellBash, params, nil, nil, nil, "", time.Time{}, 0)
	require.NoError(t, err)
	sig := &CommandSignature{Algorithm: "ecdsa-p256-sha256", Value: "sig", PublicKey: "pub"}
	run2, err := SynthesizeCommandRunForDevices(ctx, manager, queue, devices, "t", "operator-2", fleet.Filter{},
		"echo hi", scriptmodule.ShellBash, params, sig, nil, []string{"device-001"}, "nonce-2", time.Now().Add(time.Minute), time.Minute)
	require.NoError(t, err)
	run3, err := SynthesizeCommandRunForDevices(ctx, manager, queue, devices, "t", "operator-1", fleet.Filter{},
		"echo hi", scriptmodule.ShellBash, map[string]string{"key": "other"}, nil, nil, nil, "", time.Time{}, 0)
	require.NoError(t, err)

	assert.Equal(t, ResultCodeDeduplicated, onlyJob(t, manager, run2).ResultCode)
	queued := queue.PeekForDevice("device-001")
	require.Len(t, queued, 2)
	ids := []string{queued[0].ExecutionID, queued[1].ExecutionID}
	assert.ElementsMatch(t, []string{onlyJob(t, manager, run1).ExecutionID, onlyJob(t, manager, run3).ExecutionID}, ids)
}

// When the duplicate's outcome cannot be recorded, the new run is rolled back:
// it fails, its own queued entry is cancelled, and the first run's entry stays.
func TestSynthesizeCommandRunForDevices_DeduplicateStoreFailureRollsBack(t *testing.T) {
	ctx := context.Background()
	store := newTestRunStore(t)
	manager := NewManager(store, nil)
	failing := NewManager(failingResultCodeStore{RunStore: store}, nil)
	queue := newTestExecutionQueue()

	run1 := startCommand(t, manager, queue, "echo hi", scriptmodule.ShellBash, "device-a")
	job1 := onlyJob(t, manager, run1)

	devices := []fleet.StewardResult{{ID: "device-b", TenantID: "t"}, {ID: "device-a", TenantID: "t"}}
	_, err := SynthesizeCommandRunForDevices(ctx, failing, queue, devices, "t", "u", fleet.Filter{},
		"echo hi", scriptmodule.ShellBash, map[string]string{"key": "value"}, nil, nil, nil, "", time.Time{}, 0)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already queued: record deduplicated job")
	assert.Contains(t, err.Error(), "injected result code failure")
	assert.NotContains(t, err.Error(), "echo hi", "the command text is never in an error")

	runs, err := store.ListRuns("t", 10, 0)
	require.NoError(t, err)
	require.Len(t, runs, 2)
	var run2 string
	for _, r := range runs {
		if r.RunID != run1 {
			run2 = r.RunID
		}
	}
	rec2, err := manager.GetRun(ctx, run2)
	require.NoError(t, err)
	assert.Equal(t, RunStatusFailed, rec2.Status)
	jobs2, err := manager.ListRunJobs(ctx, run2)
	require.NoError(t, err)
	require.Len(t, jobs2, 2)
	for _, j := range jobs2 {
		assert.Equal(t, JobStatusCancelled, j.Status)
	}

	assert.Equal(t, 0, queue.GetQueueDepth("device-b"), "the new run's own entry is cancelled")
	queued := queue.PeekForDevice("device-a")
	require.Len(t, queued, 1)
	assert.Equal(t, job1.ExecutionID, queued[0].ExecutionID, "the rollback does not cancel the first run's entry")
	rec1, err := manager.GetRun(ctx, run1)
	require.NoError(t, err)
	assert.Equal(t, RunStatusRunning, rec1.Status)
}
