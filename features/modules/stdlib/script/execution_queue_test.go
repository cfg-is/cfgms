// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package script

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// ----------------------------------------------------------------------------
// Test helpers
// ----------------------------------------------------------------------------

// testScriptRepo is a real in-memory ScriptRepository for queue tests.
// It is NOT a mock — it implements the full ScriptRepository contract.
type testScriptRepo struct {
	scripts map[string]*VersionedScript // id → latest
}

func newTestScriptRepo() *testScriptRepo {
	return &testScriptRepo{scripts: make(map[string]*VersionedScript)}
}

func (r *testScriptRepo) Create(script *VersionedScript) error {
	r.scripts[script.Metadata.ID] = script
	return nil
}

func (r *testScriptRepo) Get(id string, _ string) (*VersionedScript, error) {
	s, ok := r.scripts[id]
	if !ok {
		return nil, fmt.Errorf("script %q not found", id)
	}
	return s, nil
}

func (r *testScriptRepo) List(_ *ScriptFilter) ([]*ScriptMetadata, error) {
	out := make([]*ScriptMetadata, 0, len(r.scripts))
	for _, s := range r.scripts {
		out = append(out, s.Metadata)
	}
	return out, nil
}

func (r *testScriptRepo) Update(script *VersionedScript) error {
	r.scripts[script.Metadata.ID] = script
	return nil
}

func (r *testScriptRepo) Delete(id string, _ string) error {
	delete(r.scripts, id)
	return nil
}

func (r *testScriptRepo) ListVersions(id string) ([]*Version, error) {
	s, ok := r.scripts[id]
	if !ok {
		return nil, fmt.Errorf("script %q not found", id)
	}
	return []*Version{s.Metadata.Version}, nil
}

func (r *testScriptRepo) GetLatestVersion(id string) (*Version, error) {
	s, ok := r.scripts[id]
	if !ok {
		return nil, fmt.Errorf("script %q not found", id)
	}
	return s.Metadata.Version, nil
}

func (r *testScriptRepo) Rollback(_ string, _ string) error { return nil }

// testScript creates a VersionedScript for test use.
func testScript(id, content string) *VersionedScript {
	return &VersionedScript{
		Metadata: &ScriptMetadata{
			ID:       id,
			Name:     id,
			Version:  &Version{Major: 1, Minor: 0, Patch: 0},
			Shell:    ShellBash,
			Platform: []string{"linux"},
		},
		Content: content,
		Hash:    fmt.Sprintf("%x", id), // simplified hash for tests
	}
}

// newTestQueue creates an ExecutionQueue backed by an InMemoryQueueStore.
// It is the standard helper for all existing tests to maintain API parity.
func newTestQueue(monitor *ExecutionMonitor, maxAge time.Duration) *ExecutionQueue {
	return NewExecutionQueue(monitor, maxAge, nil, nil, 0)
}

// newQueuedExec creates a minimal QueuedExecution for tests.
func newQueuedExec(executionID, scriptRef string) *QueuedExecution {
	return &QueuedExecution{
		ExecutionID: executionID,
		ScriptID:    scriptRef,
		ScriptRef:   scriptRef,
		Shell:       ShellBash,
		Timeout:     5 * time.Minute,
	}
}

// ----------------------------------------------------------------------------
// Existing API tests (updated for new QueuedExecution shape)
// ----------------------------------------------------------------------------

func TestExecutionQueueBasics(t *testing.T) {
	monitor := NewExecutionMonitor()
	queue := newTestQueue(monitor, 1*time.Hour)
	defer queue.Stop()

	execution := newQueuedExec("exec-001", "script-123")

	err := queue.QueueStepExecution(NewStepCapability(), "device-001", execution)
	require.NoError(t, err)

	depth := queue.GetQueueDepth("device-001")
	assert.Equal(t, 1, depth)

	peeked := queue.PeekForDevice("device-001")
	require.Len(t, peeked, 1)
	assert.Equal(t, "exec-001", peeked[0].ExecutionID)

	dequeued, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	require.Len(t, dequeued, 1)
	assert.Equal(t, "exec-001", dequeued[0].ExecutionID)

	// After dequeue the entry is in dispatched state, still counted in active depth
	depth = queue.GetQueueDepth("device-001")
	assert.Equal(t, 1, depth) // dispatched entry still active

	// Acknowledge completion — entry moves out of active queue
	err = queue.AcknowledgeCompletion("exec-001", "device-001", QueueStateCompleted, nil)
	require.NoError(t, err)

	depth = queue.GetQueueDepth("device-001")
	assert.Equal(t, 0, depth)
}

func TestExecutionQueueMultipleDevices(t *testing.T) {
	monitor := NewExecutionMonitor()
	queue := newTestQueue(monitor, 1*time.Hour)
	defer queue.Stop()

	for i := 1; i <= 3; i++ {
		for j := 1; j <= 2; j++ {
			execID := fmt.Sprintf("exec-%d-%d", i, j)
			execution := &QueuedExecution{
				ExecutionID: execID,
				ScriptID:    fmt.Sprintf("script-%d-%d", i, j), // distinct script per execution
				ScriptRef:   fmt.Sprintf("script-%d-%d", i, j),
				Shell:       ShellBash,
			}
			err := queue.QueueStepExecution(NewStepCapability(), fmt.Sprintf("device-%03d", i), execution)
			require.NoError(t, err)
		}
	}

	totalDepth := queue.GetTotalQueueDepth()
	assert.Equal(t, 6, totalDepth)

	for i := 1; i <= 3; i++ {
		depth := queue.GetQueueDepth(fmt.Sprintf("device-%03d", i))
		assert.Equal(t, 2, depth)
	}

	dequeued, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	assert.Len(t, dequeued, 2)

	// device-001 entries are now dispatched (still counted as active)
	totalDepth = queue.GetTotalQueueDepth()
	assert.Equal(t, 6, totalDepth)

	// Acknowledge all device-001 completions — entries leave active queue
	for _, d := range dequeued {
		require.NoError(t, queue.AcknowledgeCompletion(d.ExecutionID, "device-001", QueueStateCompleted, nil))
	}

	totalDepth = queue.GetTotalQueueDepth()
	assert.Equal(t, 4, totalDepth, "after completion, only device-002 and device-003 entries remain")
}

func TestExecutionQueueExpiration(t *testing.T) {
	monitor := NewExecutionMonitor()
	queue := newTestQueue(monitor, 1*time.Hour)
	defer queue.Stop()

	// Set ExpiresAt directly to a past time to avoid time.Sleep
	execution := &QueuedExecution{
		ExecutionID: "exec-001",
		ScriptID:    "script-123",
		ScriptRef:   "script-123",
		Shell:       ShellBash,
		QueuedAt:    time.Now().Add(-2 * time.Hour),
		ExpiresAt:   time.Now().Add(-1 * time.Hour), // already expired
	}

	err := queue.QueueStepExecution(NewStepCapability(), "device-001", execution)
	require.NoError(t, err)

	// Dequeue should return empty (entry is expired)
	dequeued, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	assert.Len(t, dequeued, 0)
}

func TestExecutionQueueCancellation(t *testing.T) {
	monitor := NewExecutionMonitor()
	queue := newTestQueue(monitor, 1*time.Hour)
	defer queue.Stop()

	for i := 1; i <= 3; i++ {
		// Distinct scripts to avoid dedup
		execution := newQueuedExec(fmt.Sprintf("exec-%03d", i), fmt.Sprintf("script-%03d", i))
		err := queue.QueueStepExecution(NewStepCapability(), "device-001", execution)
		require.NoError(t, err)
	}

	assert.Equal(t, 3, queue.GetQueueDepth("device-001"))

	err := queue.CancelExecution("device-001", "exec-002")
	require.NoError(t, err)

	assert.Equal(t, 2, queue.GetQueueDepth("device-001"))

	dequeued, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	require.Len(t, dequeued, 2)

	ids := []string{dequeued[0].ExecutionID, dequeued[1].ExecutionID}
	assert.Contains(t, ids, "exec-001")
	assert.Contains(t, ids, "exec-003")
	assert.NotContains(t, ids, "exec-002")
}

func TestExecutionQueueActiveEntryState(t *testing.T) {
	queue := newTestQueue(NewExecutionMonitor(), time.Hour)
	defer queue.Stop()

	require.NoError(t, queue.QueueStepExecution(NewStepCapability(), "device-001", newQueuedExec("exec-a", "script-a")))
	require.NoError(t, queue.QueueStepExecution(NewStepCapability(), "device-001", newQueuedExec("exec-b", "script-b")))

	state, err := queue.ActiveEntryState("device-001", "exec-a")
	require.NoError(t, err)
	assert.Equal(t, QueueStateQueued, state)

	_, err = queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	state, err = queue.ActiveEntryState("device-001", "exec-a")
	require.NoError(t, err)
	assert.Equal(t, QueueStateDispatched, state)

	require.NoError(t, queue.CancelExecution("device-001", "exec-a"))
	state, err = queue.ActiveEntryState("device-001", "exec-a")
	require.NoError(t, err)
	assert.Empty(t, state, "a cancelled entry is not active")

	state, err = queue.ActiveEntryState("device-002", "exec-b")
	require.NoError(t, err)
	assert.Empty(t, state, "an entry of another device is not reported")
}

func TestExecutionQueueCancelNonExistent(t *testing.T) {
	monitor := NewExecutionMonitor()
	queue := newTestQueue(monitor, 1*time.Hour)
	defer queue.Stop()

	err := queue.CancelExecution("device-001", "exec-001")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no queued executions")

	execution := newQueuedExec("exec-001", "script-123")
	err = queue.QueueStepExecution(NewStepCapability(), "device-001", execution)
	require.NoError(t, err)

	err = queue.CancelExecution("device-001", "exec-999")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "not found in queue")
}

// TestPrepareExecutionForDevice_EnvironmentNeverCarriesAPIKey proves on the real
// queue that an execution queued, dequeued and prepared for delivery carries its
// own environment variables and no CFGMS_API_KEY: a script run is never given an
// API key.
func TestPrepareExecutionForDevice_EnvironmentNeverCarriesAPIKey(t *testing.T) {
	queue := newTestQueue(NewExecutionMonitor(), 1*time.Hour)
	defer queue.Stop()

	execution := newQueuedExec("exec-001", "script-123")
	execution.Environment = map[string]string{"TEST_VAR": "test_value"}
	require.NoError(t, queue.QueueStepExecution(NewStepCapability(), "device-001", execution))

	dequeued, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	require.Len(t, dequeued, 1)

	prepared, err := queue.PrepareExecutionForDevice(context.Background(), "device-001", "tenant-123", dequeued[0])
	require.NoError(t, err)
	assert.Equal(t, "exec-001", prepared.ExecutionID)
	assert.Equal(t, "script-123", prepared.ScriptID)
	assert.Equal(t, ShellBash, prepared.Shell)
	assert.Equal(t, map[string]string{"TEST_VAR": "test_value"}, prepared.Environment)
	assert.NotContains(t, prepared.Environment, "CFGMS_API_KEY")
}

func TestQueueStatistics(t *testing.T) {
	monitor := NewExecutionMonitor()
	queue := newTestQueue(monitor, 100*time.Millisecond)
	defer queue.Stop()

	for i := 1; i <= 3; i++ {
		execution := newQueuedExec(fmt.Sprintf("exec-%03d", i), fmt.Sprintf("script-%03d", i))
		err := queue.QueueStepExecution(NewStepCapability(), fmt.Sprintf("device-%03d", i), execution)
		require.NoError(t, err)
	}

	// Add a second execution to device-001 with a different script
	execution := newQueuedExec("exec-004", "script-004")
	err := queue.QueueStepExecution(NewStepCapability(), "device-001", execution)
	require.NoError(t, err)

	stats := queue.GetStatistics()
	assert.Equal(t, 3, stats.TotalDevicesWithQueue)
	assert.Equal(t, 4, stats.TotalQueuedExecutions)
	assert.Equal(t, 2, stats.DeviceQueueDepths["device-001"])
	assert.Equal(t, 1, stats.DeviceQueueDepths["device-002"])
	assert.Equal(t, 1, stats.DeviceQueueDepths["device-003"])
	assert.Equal(t, 0, stats.ExpiredExecutions)

	// Mark all entries as expired by direct store manipulation (avoids time.Sleep)
	inMemStore := queue.store.(*InMemoryQueueStore)
	inMemStore.mu.Lock()
	for _, entry := range inMemStore.entries {
		entry.ExpiresAt = time.Now().Add(-1 * time.Hour)
	}
	inMemStore.mu.Unlock()

	queue.performMaintenance()

	stats = queue.GetStatistics()
	assert.Equal(t, 4, stats.ExpiredExecutions)
}

func TestListQueuedExecutions(t *testing.T) {
	monitor := NewExecutionMonitor()
	queue := newTestQueue(monitor, 1*time.Hour)
	defer queue.Stop()

	for i := 1; i <= 2; i++ {
		for j := 1; j <= 2; j++ {
			// Distinct scripts to avoid dedup
			execution := newQueuedExec(fmt.Sprintf("exec-%d-%d", i, j), fmt.Sprintf("script-%d-%d", i, j))
			err := queue.QueueStepExecution(NewStepCapability(), fmt.Sprintf("device-%03d", i), execution)
			require.NoError(t, err)
		}
	}

	all := queue.ListQueuedExecutions()
	assert.Len(t, all, 2)
	assert.Len(t, all["device-001"], 2)
	assert.Len(t, all["device-002"], 2)

	// Verify returned copy is isolated from internal state
	all["device-001"][0].ExecutionID = "modified"
	peeked := queue.PeekForDevice("device-001")
	assert.NotEqual(t, "modified", peeked[0].ExecutionID)
}

func TestCleanupExpired(t *testing.T) {
	monitor := NewExecutionMonitor()
	queue := newTestQueue(monitor, 100*time.Millisecond)
	defer queue.Stop()

	for i := 1; i <= 5; i++ {
		// Distinct scripts to avoid dedup
		execution := newQueuedExec(fmt.Sprintf("exec-%03d", i), fmt.Sprintf("script-%03d", i))
		err := queue.QueueStepExecution(NewStepCapability(), "device-001", execution)
		require.NoError(t, err)
	}

	assert.Equal(t, 5, queue.GetQueueDepth("device-001"))

	// Expire all entries by direct store manipulation (avoids time.Sleep)
	inMemStore := queue.store.(*InMemoryQueueStore)
	inMemStore.mu.Lock()
	for _, entry := range inMemStore.entries {
		entry.ExpiresAt = time.Now().Add(-1 * time.Hour)
	}
	inMemStore.mu.Unlock()

	queue.performMaintenance()

	assert.Equal(t, 0, queue.GetQueueDepth("device-001"))
	assert.Equal(t, 0, queue.GetTotalQueueDepth())
}

func TestDequeuePartialExpiration(t *testing.T) {
	monitor := NewExecutionMonitor()
	queue := newTestQueue(monitor, 1*time.Hour)
	defer queue.Stop()

	for i := 1; i <= 3; i++ {
		scriptRef := fmt.Sprintf("script-%03d", i) // distinct scripts to avoid dedup
		execution := &QueuedExecution{
			ExecutionID: fmt.Sprintf("exec-%03d", i),
			ScriptID:    scriptRef,
			ScriptRef:   scriptRef,
			Shell:       ShellBash,
			QueuedAt:    time.Now(),
		}
		if i == 2 {
			execution.ExpiresAt = time.Now().Add(-1 * time.Hour) // already expired
		} else {
			execution.ExpiresAt = time.Now().Add(1 * time.Hour)
		}

		err := queue.QueueStepExecution(NewStepCapability(), "device-001", execution)
		require.NoError(t, err)
	}

	dequeued, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	assert.Len(t, dequeued, 2)

	ids := []string{dequeued[0].ExecutionID, dequeued[1].ExecutionID}
	assert.Contains(t, ids, "exec-001")
	assert.Contains(t, ids, "exec-003")
	assert.NotContains(t, ids, "exec-002")
}

func TestQueueExecutionAutoTimestamps(t *testing.T) {
	monitor := NewExecutionMonitor()
	queue := newTestQueue(monitor, 2*time.Hour)
	defer queue.Stop()

	execution := newQueuedExec("exec-001", "script-123")

	before := time.Now()
	err := queue.QueueStepExecution(NewStepCapability(), "device-001", execution)
	require.NoError(t, err)
	after := time.Now()

	peeked := queue.PeekForDevice("device-001")
	require.Len(t, peeked, 1)

	assert.True(t, peeked[0].QueuedAt.After(before) || peeked[0].QueuedAt.Equal(before))
	assert.True(t, peeked[0].QueuedAt.Before(after) || peeked[0].QueuedAt.Equal(after))

	expectedExpiry := peeked[0].QueuedAt.Add(2 * time.Hour)
	timeDiff := peeked[0].ExpiresAt.Sub(expectedExpiry)
	assert.True(t, timeDiff < 1*time.Second && timeDiff > -1*time.Second)
}

func TestPeekReturnsDeepCopy(t *testing.T) {
	monitor := NewExecutionMonitor()
	queue := newTestQueue(monitor, 1*time.Hour)
	defer queue.Stop()

	execution := newQueuedExec("exec-001", "script-123")

	err := queue.QueueStepExecution(NewStepCapability(), "device-001", execution)
	require.NoError(t, err)

	peeked := queue.PeekForDevice("device-001")
	peeked[0].ExecutionID = "modified"

	peeked2 := queue.PeekForDevice("device-001")
	assert.Equal(t, "exec-001", peeked2[0].ExecutionID)
}

// ----------------------------------------------------------------------------
// New tests: durable queue acceptance criteria
// ----------------------------------------------------------------------------

// TestDurablePersistenceAcrossRestart verifies that queued executions survive
// an ExecutionQueue restart (controller restart simulation) by sharing the same
// QueueStore.
func TestDurablePersistenceAcrossRestart(t *testing.T) {
	monitor := NewExecutionMonitor()
	store := NewInMemoryQueueStore()

	// First queue instance — simulate initial controller
	queue1 := NewExecutionQueue(monitor, 1*time.Hour, store, nil, 0)
	defer queue1.Stop()

	for i := 1; i <= 3; i++ {
		// Distinct scripts to avoid dedup
		execution := newQueuedExec(fmt.Sprintf("exec-%03d", i), fmt.Sprintf("script-abc-%03d", i))
		err := queue1.QueueStepExecution(NewStepCapability(), "device-001", execution)
		require.NoError(t, err)
	}

	require.Equal(t, 3, queue1.GetQueueDepth("device-001"))

	// Simulate controller restart: create a new ExecutionQueue over the same store
	queue2 := NewExecutionQueue(monitor, 1*time.Hour, store, nil, 0)
	defer queue2.Stop()

	// All executions must still be present after "restart"
	depth := queue2.GetQueueDepth("device-001")
	assert.Equal(t, 3, depth, "queued executions must survive controller restart")

	dequeued, err := queue2.DequeueForDevice("device-001")
	require.NoError(t, err)
	assert.Len(t, dequeued, 3)
}

// TestDedup verifies that identical (scriptRef + deviceID + params) executions
// are deduplicated: only one entry is kept in the queued state.
// Different params produce distinct executions.
func TestDedup(t *testing.T) {
	monitor := NewExecutionMonitor()
	queue := newTestQueue(monitor, 1*time.Hour)
	defer queue.Stop()

	base := &QueuedExecution{
		ExecutionID: "exec-001",
		ScriptID:    "script-dedup",
		ScriptRef:   "script-dedup",
		Shell:       ShellBash,
		Parameters:  map[string]string{"key": "value"},
	}

	// First enqueue succeeds
	err := queue.QueueStepExecution(NewStepCapability(), "device-001", base)
	require.NoError(t, err)
	assert.Equal(t, 1, queue.GetQueueDepth("device-001"))

	// Duplicate enqueue (same script + device + params) is silently ignored
	dup := &QueuedExecution{
		ExecutionID: "exec-002", // different ID, same content
		ScriptID:    "script-dedup",
		ScriptRef:   "script-dedup",
		Shell:       ShellBash,
		Parameters:  map[string]string{"key": "value"},
	}
	err = queue.QueueStepExecution(NewStepCapability(), "device-001", dup)
	require.ErrorIs(t, err, ErrDuplicateExecution, "duplicate enqueue must return ErrDuplicateExecution")
	assert.Equal(t, 1, queue.GetQueueDepth("device-001"), "duplicate must not add a second entry")

	// Different params create a distinct execution
	differentParams := &QueuedExecution{
		ExecutionID: "exec-003",
		ScriptID:    "script-dedup",
		ScriptRef:   "script-dedup",
		Shell:       ShellBash,
		Parameters:  map[string]string{"key": "other-value"},
	}
	err = queue.QueueStepExecution(NewStepCapability(), "device-001", differentParams)
	require.NoError(t, err)
	assert.Equal(t, 2, queue.GetQueueDepth("device-001"), "different params must create distinct execution")
}

// TestParamHashDeterminism verifies ComputeParamHash is deterministic
// regardless of map insertion order.
func TestParamHashDeterminism(t *testing.T) {
	params1 := map[string]string{"a": "1", "b": "2", "c": "3"}
	params2 := map[string]string{"c": "3", "a": "1", "b": "2"}
	params3 := map[string]string{"b": "2", "c": "3", "a": "1"}

	h1 := ComputeParamHash("script-ref", "device-001", params1, "", nil)
	h2 := ComputeParamHash("script-ref", "device-001", params2, "", nil)
	h3 := ComputeParamHash("script-ref", "device-001", params3, "", nil)

	assert.Equal(t, h1, h2, "param hash must be deterministic regardless of map order")
	assert.Equal(t, h1, h3)

	// Different params → different hash
	different := map[string]string{"a": "1", "b": "9", "c": "3"}
	hDiff := ComputeParamHash("script-ref", "device-001", different, "", nil)
	assert.NotEqual(t, h1, hDiff)
}

// TestLatestVersionResolution verifies that PrepareExecutionForDevice resolves
// the latest script content from the repository at dispatch time.
func TestLatestVersionResolution(t *testing.T) {
	monitor := NewExecutionMonitor()
	repo := newTestScriptRepo()
	repo.scripts["script-abc"] = testScript("script-abc", "echo initial-version")

	queue := NewExecutionQueue(monitor, 1*time.Hour, nil, repo, 0)
	defer queue.Stop()

	execution := newQueuedExec("exec-001", "script-abc")
	err := queue.QueueStepExecution(NewStepCapability(), "device-001", execution)
	require.NoError(t, err)

	// Update script to a new version in the repo (simulates script update before device reconnects)
	repo.scripts["script-abc"] = testScript("script-abc", "echo latest-version")

	dequeued, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	require.Len(t, dequeued, 1)

	// PrepareExecutionForDevice must resolve the current (latest) content
	prepared, err := queue.PrepareExecutionForDevice(context.Background(), "device-001", "tenant-001", dequeued[0])
	require.NoError(t, err)

	assert.Equal(t, "echo latest-version", prepared.ScriptContent,
		"latest version must be resolved at dispatch time, not at queue time")
}

// TestDispatchedRequeuedOnTimeout verifies that dispatched executions whose
// DispatchedAt exceeds the dispatch timeout are reverted to queued state.
func TestDispatchedRequeuedOnTimeout(t *testing.T) {
	monitor := NewExecutionMonitor()
	store := NewInMemoryQueueStore()
	dispatchTimeout := 1 * time.Hour
	queue := NewExecutionQueue(monitor, 1*time.Hour, store, nil, dispatchTimeout)
	defer queue.Stop()

	execution := newQueuedExec("exec-001", "script-xyz")
	err := queue.QueueStepExecution(NewStepCapability(), "device-001", execution)
	require.NoError(t, err)

	// Dispatch the execution
	dequeued, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	require.Len(t, dequeued, 1)
	assert.Equal(t, QueueStateDispatched, dequeued[0].State)

	// Simulate the dispatch timeout by backdating DispatchedAt directly (no time.Sleep needed)
	inMemStore := store.(*InMemoryQueueStore)
	inMemStore.mu.Lock()
	pastTime := time.Now().Add(-2 * time.Hour)
	inMemStore.entries["exec-001"].DispatchedAt = &pastTime
	inMemStore.mu.Unlock()

	// Trigger stale requeue
	count, err := store.RequeueStale(dispatchTimeout)
	require.NoError(t, err)
	assert.Equal(t, 1, count, "timed-out dispatched execution must be re-queued")

	// Peek confirms entry is back in queued state
	peeked := queue.PeekForDevice("device-001")
	require.Len(t, peeked, 1)
	assert.Equal(t, QueueStateQueued, peeked[0].State,
		"entry must be in queued state after timeout revert")
}

// TestRequeueStale_OverdueEntryExpires verifies that a timed-out dispatched entry
// past its ExpiresAt expires instead of going back to queued.
func TestRequeueStale_OverdueEntryExpires(t *testing.T) {
	store := NewInMemoryQueueStore()
	long := time.Now().Add(-2 * time.Hour)
	require.NoError(t, store.Enqueue(&QueueEntry{ExecutionID: "overdue", DeviceID: "device-001",
		State: QueueStateDispatched, DispatchedAt: &long, ExpiresAt: time.Now().Add(-time.Minute)}))

	n, err := store.RequeueStale(time.Hour)
	require.NoError(t, err)
	assert.Zero(t, n)
	entry, err := store.Get("overdue")
	require.NoError(t, err)
	assert.Equal(t, QueueStateExpired, entry.State)
}

// failingMaintenanceStore is the real store whose CleanupExpired fails.
type failingMaintenanceStore struct{ QueueStore }

func (failingMaintenanceStore) CleanupExpired() (int, error) {
	return 0, errors.New("cleanup refused by the store")
}

// TestPerformMaintenance_FailedStepIsLoggedAndDoesNotStopTheOther verifies that a
// failed step leaves a log line and the other step still runs.
func TestPerformMaintenance_FailedStepIsLoggedAndDoesNotStopTheOther(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, logging.InitializeGlobalLogging(&logging.LoggingConfig{
		Provider: "file", Level: "DEBUG", ServiceName: "test", Component: "queue_test", BatchSize: 1,
		Config: map[string]interface{}{"directory": dir, "max_file_size": 10 * 1024 * 1024, "max_files": 5},
	}))
	logging.InitializeGlobalLoggerFactory("test", "queue_test")
	manager := logging.GetGlobalLoggingManager()
	t.Cleanup(func() { _ = manager.Close() })

	store := failingMaintenanceStore{NewInMemoryQueueStore()}
	queue := NewExecutionQueue(NewExecutionMonitor(), time.Hour, store, nil, time.Hour)
	defer queue.Stop()
	long := time.Now().Add(-2 * time.Hour)
	require.NoError(t, store.Enqueue(&QueueEntry{ExecutionID: "stale", DeviceID: "device-001",
		State: QueueStateDispatched, DispatchedAt: &long, ExpiresAt: time.Now().Add(time.Hour)}))

	queue.performMaintenance()

	entry, err := store.Get("stale")
	require.NoError(t, err)
	assert.Equal(t, QueueStateQueued, entry.State)
	require.NoError(t, manager.Flush(context.Background()))
	files, err := filepath.Glob(filepath.Join(dir, "*"))
	require.NoError(t, err)
	var logged strings.Builder
	for _, file := range files {
		content, err := os.ReadFile(file) //nolint:gosec // a file of the test's own directory
		require.NoError(t, err)
		logged.Write(content)
	}
	assert.Contains(t, logged.String(), "cleanup refused by the store")
}

// TestRedispatchOnStewardReconnect verifies that when a steward reconnects
// without having reported completion for a dispatched execution, the controller
// re-dispatches it.
func TestRedispatchOnStewardReconnect(t *testing.T) {
	monitor := NewExecutionMonitor()
	queue := newTestQueue(monitor, 1*time.Hour)
	defer queue.Stop()

	execution := newQueuedExec("exec-001", "script-reconnect")
	err := queue.QueueStepExecution(NewStepCapability(), "device-001", execution)
	require.NoError(t, err)

	// First connect: dispatch the execution
	dispatched, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	require.Len(t, dispatched, 1)

	// Steward disconnects without calling AcknowledgeCompletion

	// Second connect (steward reconnects): controller must re-dispatch
	redispatched, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	require.Len(t, redispatched, 1, "execution must be re-dispatched on steward reconnect")
	assert.Equal(t, "exec-001", redispatched[0].ExecutionID)
}

// TestCompletionAcknowledgment verifies the full completion lifecycle:
// queued → dispatched → completed.
func TestCompletionAcknowledgment(t *testing.T) {
	monitor := NewExecutionMonitor()
	store := NewInMemoryQueueStore()
	queue := NewExecutionQueue(monitor, 1*time.Hour, store, nil, 0)
	defer queue.Stop()

	execution := newQueuedExec("exec-001", "script-ack")
	err := queue.QueueStepExecution(NewStepCapability(), "device-001", execution)
	require.NoError(t, err)

	// Dispatch
	dequeued, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	require.Len(t, dequeued, 1)

	// Confirm dispatched state is visible
	assert.Equal(t, 1, queue.GetQueueDepth("device-001"), "dispatched entry still active")

	// Acknowledge success
	err = queue.AcknowledgeCompletion("exec-001", "device-001", QueueStateCompleted, nil)
	require.NoError(t, err)

	// Entry removed from active queue
	assert.Equal(t, 0, queue.GetQueueDepth("device-001"), "completed entry must leave active queue")

	// Entry retained in store (for audit)
	storeStats, err := store.GetStats()
	require.NoError(t, err)
	assert.Equal(t, 1, storeStats.CompletedCount, "completed entry must be retained in store")
	assert.Equal(t, 0, storeStats.QueuedCount+storeStats.DispatchedCount)
}

// TestFailedCompletionRetained verifies that failed executions are retained in
// the store for audit purposes.
func TestFailedCompletionRetained(t *testing.T) {
	monitor := NewExecutionMonitor()
	store := NewInMemoryQueueStore()
	queue := NewExecutionQueue(monitor, 1*time.Hour, store, nil, 0)
	defer queue.Stop()

	execution := newQueuedExec("exec-001", "script-fail")
	require.NoError(t, queue.QueueStepExecution(NewStepCapability(), "device-001", execution))

	dequeued, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	require.Len(t, dequeued, 1)

	err = queue.AcknowledgeCompletion("exec-001", "device-001", QueueStateFailed, nil)
	require.NoError(t, err)

	storeStats, err := store.GetStats()
	require.NoError(t, err)
	assert.Equal(t, 1, storeStats.FailedCount, "failed entry must be retained in store")
}

// TestAcknowledgeCompletionErrors tests error paths in AcknowledgeCompletion.
func TestAcknowledgeCompletionErrors(t *testing.T) {
	monitor := NewExecutionMonitor()
	queue := newTestQueue(monitor, 1*time.Hour)
	defer queue.Stop()

	// Unknown execution
	err := queue.AcknowledgeCompletion("unknown-exec", "device-001", QueueStateCompleted, nil)
	assert.Error(t, err)

	// Queue an execution but don't dispatch it — can't acknowledge a queued entry
	execution := newQueuedExec("exec-001", "script-err")
	require.NoError(t, queue.QueueStepExecution(NewStepCapability(), "device-001", execution))

	err = queue.AcknowledgeCompletion("exec-001", "device-001", QueueStateCompleted, nil)
	assert.Error(t, err, "acknowledging a queued (not dispatched) entry must fail")
}

// TestAcknowledgeCompletionInvalidState verifies that AcknowledgeCompletion
// rejects invalid terminal states (B4: missing error path coverage).
func TestAcknowledgeCompletionInvalidState(t *testing.T) {
	monitor := NewExecutionMonitor()
	store := NewInMemoryQueueStore()
	queue := NewExecutionQueue(monitor, 1*time.Hour, store, nil, 0)
	defer queue.Stop()

	execution := newQueuedExec("exec-001", "script-invalid-state")
	require.NoError(t, queue.QueueStepExecution(NewStepCapability(), "device-001", execution))

	// Dispatch first
	_, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)

	// Passing a non-terminal state (e.g., QueueStateQueued) must fail
	err = store.AcknowledgeCompletion("exec-001", "device-001", QueueStateQueued, nil)
	assert.Error(t, err, "AcknowledgeCompletion must reject non-terminal state QueueStateQueued")

	// Passing a dispatched state must also fail
	err = store.AcknowledgeCompletion("exec-001", "device-001", QueueStateDispatched, nil)
	assert.Error(t, err, "AcknowledgeCompletion must reject QueueStateDispatched")
}

// TestCancelDispatchedEntry verifies that a dispatched (in-flight) execution
// can be cancelled (B5: missing dispatched-cancel coverage).
func TestCancelDispatchedEntry(t *testing.T) {
	monitor := NewExecutionMonitor()
	queue := newTestQueue(monitor, 1*time.Hour)
	defer queue.Stop()

	execution := newQueuedExec("exec-001", "script-cancel-dispatched")
	require.NoError(t, queue.QueueStepExecution(NewStepCapability(), "device-001", execution))

	// Dispatch the execution
	dequeued, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	require.Len(t, dequeued, 1)
	assert.Equal(t, QueueStateDispatched, dequeued[0].State)

	// Cancel while dispatched — must succeed
	err = queue.CancelExecution("device-001", "exec-001")
	require.NoError(t, err, "cancelling a dispatched execution must succeed")

	// Entry no longer in active queue
	assert.Equal(t, 0, queue.GetQueueDepth("device-001"), "cancelled entry must leave active queue")
}

// TestCancelTerminalStateEntry verifies that cancelling a completed/failed entry
// returns an error (B6: missing terminal-state cancel error path).
func TestCancelTerminalStateEntry(t *testing.T) {
	monitor := NewExecutionMonitor()
	store := NewInMemoryQueueStore()
	queue := NewExecutionQueue(monitor, 1*time.Hour, store, nil, 0)
	defer queue.Stop()

	execution := newQueuedExec("exec-001", "script-terminal-cancel")
	require.NoError(t, queue.QueueStepExecution(NewStepCapability(), "device-001", execution))

	// Dispatch and complete
	_, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	require.NoError(t, queue.AcknowledgeCompletion("exec-001", "device-001", QueueStateCompleted, nil))

	// Attempting to cancel a completed entry must fail (no active entries for device)
	err = queue.CancelExecution("device-001", "exec-001")
	assert.Error(t, err, "cancelling a completed entry must return an error")
}

// TestPrepareExecutionForDevice_InlineContentFromMetadata verifies Issue #1995
// root cause A: an ad-hoc (inline) execution carries no ScriptRef/ScriptID, so
// PrepareExecutionForDevice must resolve the literal script body from
// Metadata["inline_script_content"] rather than leaving ScriptContent empty.
func TestPrepareExecutionForDevice_InlineContentFromMetadata(t *testing.T) {
	monitor := NewExecutionMonitor()
	// A repo is wired but must NOT be consulted for inline runs (no scriptRef).
	repo := newTestScriptRepo()
	queue := NewExecutionQueue(monitor, 1*time.Hour, nil, repo, 0)
	defer queue.Stop()

	const inlineBody = "Write-Output 'hello from inline'"
	execution := &QueuedExecution{
		ExecutionID: "exec-inline-1",
		Shell:       ShellPwsh,
		Timeout:     5 * time.Minute,
		Metadata: map[string]interface{}{
			"inline_script_content": inlineBody,
		},
	}
	require.NoError(t, queue.QueueStepExecution(NewStepCapability(), "device-001", execution))

	dequeued, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	require.Len(t, dequeued, 1)

	prepared, err := queue.PrepareExecutionForDevice(context.Background(), "device-001", "tenant-001", dequeued[0])
	require.NoError(t, err)
	assert.Equal(t, inlineBody, prepared.ScriptContent,
		"inline content must be resolved from Metadata when scriptRef is empty")
	assert.Empty(t, prepared.ScriptVersion, "inline content has no repository version")
}

// TestPrepareExecutionForDevice_LibraryScriptUnchanged verifies that the library
// (scriptRef != "") path still resolves content from the repository and is NOT
// affected by the inline fallback (Issue #1995 regression guard).
func TestPrepareExecutionForDevice_LibraryScriptUnchanged(t *testing.T) {
	monitor := NewExecutionMonitor()
	repo := newTestScriptRepo()
	repo.scripts["script-lib"] = testScript("script-lib", "echo from-repo")
	queue := NewExecutionQueue(monitor, 1*time.Hour, nil, repo, 0)
	defer queue.Stop()

	// A library execution that ALSO has stray inline metadata must prefer the repo.
	execution := newQueuedExec("exec-lib-1", "script-lib")
	execution.Metadata = map[string]interface{}{
		"inline_script_content": "echo SHOULD-NOT-BE-USED",
	}
	require.NoError(t, queue.QueueStepExecution(NewStepCapability(), "device-002", execution))

	dequeued, err := queue.DequeueForDevice("device-002")
	require.NoError(t, err)
	require.Len(t, dequeued, 1)

	prepared, err := queue.PrepareExecutionForDevice(context.Background(), "device-002", "tenant-001", dequeued[0])
	require.NoError(t, err)
	assert.Equal(t, "echo from-repo", prepared.ScriptContent,
		"library script must resolve from the repository, ignoring inline metadata")
}

// TestStewardActionEntryRoundTrip verifies that a steward-action entry keeps
// Kind and Action through QueueExecution, the store and DequeueForDevice, and
// that two different verbs on the same target are distinct entries (Issue #4625).
func TestStewardActionEntryRoundTrip(t *testing.T) {
	queue := newTestQueue(NewExecutionMonitor(), time.Hour)
	defer queue.Stop()

	action := func(verb string) *StewardActionSpec {
		return &StewardActionSpec{Verb: verb, TargetKind: "service", TargetName: "spooler",
			Parameters: map[string]string{"grace": "5"}}
	}
	enqueue := func(id, verb string) error {
		return queue.QueueStepExecution(NewStepCapability(), "device-001", &QueuedExecution{
			ExecutionID: id,
			Kind:        QueueKindStewardAction,
			Action:      action(verb),
			Timeout:     StewardActionTimeout,
			ExpiresAt:   time.Now().Add(StewardActionTTL),
			Metadata:    map[string]interface{}{"nonce": "n-" + id},
		})
	}

	require.NoError(t, enqueue("act-1", "service.stop"))
	require.NoError(t, enqueue("act-2", "service.restart"), "a different verb on the same target is not a duplicate")
	assert.ErrorIs(t, enqueue("act-3", "service.stop"), ErrDuplicateExecution, "the same verb and target dedupes")
	assert.Equal(t, 2, queue.GetQueueDepth("device-001"))

	got, err := queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	require.Len(t, got, 2)
	byID := map[string]*QueuedExecution{got[0].ExecutionID: got[0], got[1].ExecutionID: got[1]}

	stop := byID["act-1"]
	require.NotNil(t, stop)
	assert.Equal(t, QueueKindStewardAction, stop.Kind)
	require.NotNil(t, stop.Action)
	assert.Equal(t, *action("service.stop"), *stop.Action)
	assert.Equal(t, StewardActionTimeout, stop.Timeout)
	assert.Equal(t, "n-act-1", stop.Metadata["nonce"])
	assert.Equal(t, "service.restart", byID["act-2"].Action.Verb)
}

// TestParamHashSeparatesStewardActions pins the hash contract: an action's kind
// and spec change the hash, and a script's hash is unaffected by them.
func TestParamHashSeparatesStewardActions(t *testing.T) {
	stop := &StewardActionSpec{Verb: "service.stop", TargetKind: "service", TargetName: "x"}
	start := &StewardActionSpec{Verb: "service.start", TargetKind: "service", TargetName: "x"}

	assert.NotEqual(t,
		ComputeParamHash("", "d", nil, QueueKindStewardAction, stop),
		ComputeParamHash("", "d", nil, QueueKindStewardAction, start))
	assert.NotEqual(t,
		ComputeParamHash("", "d", nil, "", nil),
		ComputeParamHash("", "d", nil, QueueKindStewardAction, stop))
	assert.Equal(t,
		ComputeParamHash("ref", "d", nil, "", nil),
		ComputeParamHash("ref", "d", map[string]string{}, QueueKindScript, stop),
		"a script hash ignores the action, and nil parameters hash like empty ones")
}

// TestInMemoryQueueStoreCancel_NotFoundSentinel verifies every "no such entry"
// outcome of Cancel satisfies business.ErrExecutionQueueEntryNotFound.
func TestInMemoryQueueStoreCancel_NotFoundSentinel(t *testing.T) {
	monitor := NewExecutionMonitor()
	queue := NewExecutionQueue(monitor, time.Hour, NewInMemoryQueueStore(), nil, 0)
	defer queue.Stop()

	// No entries at all for the device.
	err := queue.CancelExecution("device-001", "exec-unknown")
	require.Error(t, err)
	assert.True(t, errors.Is(err, business.ErrExecutionQueueEntryNotFound))

	// Device has an active entry but the execution is unknown.
	require.NoError(t, queue.QueueStepExecution(NewStepCapability(), "device-001", newQueuedExec("exec-001", "script-sentinel")))
	err = queue.CancelExecution("device-001", "exec-unknown")
	require.Error(t, err)
	assert.True(t, errors.Is(err, business.ErrExecutionQueueEntryNotFound))

	// Completed execution (device also has another active entry, so the entry is found but not cancellable).
	require.NoError(t, queue.QueueStepExecution(NewStepCapability(), "device-001", newQueuedExec("exec-002", "script-sentinel-2")))
	_, err = queue.DequeueForDevice("device-001")
	require.NoError(t, err)
	require.NoError(t, queue.AcknowledgeCompletion("exec-001", "device-001", QueueStateCompleted, nil))
	err = queue.CancelExecution("device-001", "exec-001")
	require.Error(t, err)
	assert.True(t, errors.Is(err, business.ErrExecutionQueueEntryNotFound))

	// Completed execution with no remaining active entries.
	require.NoError(t, queue.AcknowledgeCompletion("exec-002", "device-001", QueueStateCompleted, nil))
	err = queue.CancelExecution("device-001", "exec-002")
	require.Error(t, err)
	assert.True(t, errors.Is(err, business.ErrExecutionQueueEntryNotFound))
}

func TestPrepareExecution_TenantResolver(t *testing.T) {
	sm := pkgtesting.SetupTestStorage(t)
	repo, err := NewTenantScriptRepository(sm.GetConfigStore())
	require.NoError(t, err)
	seedTenantScript(t, repo, "tenant-a", "lib-script")

	queue := NewExecutionQueue(NewExecutionMonitor(), 0, nil, repo, 0)
	defer queue.Stop()

	t.Run("signature copied, tenant from metadata", func(t *testing.T) {
		prepared, err := queue.PrepareExecutionForDevice(t.Context(), "dev-1", "", &QueuedExecution{
			ExecutionID: "e1", ScriptRef: "lib-script", Shell: ShellBash,
			Metadata: map[string]interface{}{"tenant_id": "tenant-a"},
		})
		require.NoError(t, err)
		assert.Equal(t, "echo lib-script\n", prepared.ScriptContent)
		assert.Equal(t, "lib-script", prepared.ScriptRef)
		assert.Equal(t, "rsa-sha256", prepared.SignatureAlgorithm)
		assert.Equal(t, "c2ln", prepared.SignatureValue)
		assert.Equal(t, "pem", prepared.SignaturePublicKey)
	})

	t.Run("tenant argument wins", func(t *testing.T) {
		prepared, err := queue.PrepareExecutionForDevice(t.Context(), "dev-1", "tenant-a", &QueuedExecution{
			ExecutionID: "e2", ScriptRef: "lib-script", Shell: ShellBash,
		})
		require.NoError(t, err)
		assert.Equal(t, "rsa-sha256", prepared.SignatureAlgorithm)
	})

	t.Run("missing tenant fails closed", func(t *testing.T) {
		for _, meta := range []map[string]interface{}{nil, {}, {"tenant_id": ""}} {
			_, err := queue.PrepareExecutionForDevice(t.Context(), "dev-1", "", &QueuedExecution{
				ExecutionID: "e3", ScriptRef: "lib-script", Shell: ShellBash, Metadata: meta,
			})
			assert.ErrorIs(t, err, ErrTenantRequired)
		}
	})

	t.Run("other tenant does not resolve", func(t *testing.T) {
		_, err := queue.PrepareExecutionForDevice(t.Context(), "dev-1", "", &QueuedExecution{
			ExecutionID: "e4", ScriptRef: "lib-script", Shell: ShellBash,
			Metadata: map[string]interface{}{"tenant_id": "tenant-b"},
		})
		assert.Error(t, err)
	})

	t.Run("inline run is unaffected", func(t *testing.T) {
		prepared, err := queue.PrepareExecutionForDevice(t.Context(), "dev-1", "", &QueuedExecution{
			ExecutionID: "e5", Shell: ShellBash,
			Metadata: map[string]interface{}{"inline_script_content": "echo hi"},
		})
		require.NoError(t, err)
		assert.Equal(t, "echo hi", prepared.ScriptContent)
		assert.Empty(t, prepared.ScriptRef)
		assert.Empty(t, prepared.SignatureValue)
	})
}

// TestDedup_InlineCommandKeyCoversTextAndShell verifies that only an inline
// command with the same text, shell and parameters is a duplicate, and that a
// library script and a steward action keep the ComputeParamHash key.
func TestDedup_InlineCommandKeyCoversTextAndShell(t *testing.T) {
	queue := newTestQueue(NewExecutionMonitor(), time.Hour)
	defer queue.Stop()

	const device = "device-001"
	const text = "echo distinctive-command-text-7178"
	params := map[string]string{"key": "value"}
	inline := func(id, content string, shell ShellType) *QueuedExecution {
		return &QueuedExecution{
			ExecutionID: id,
			Shell:       shell,
			Parameters:  params,
			Metadata:    map[string]interface{}{"inline_script_content": content},
		}
	}

	require.NoError(t, queue.QueueExecution(device, inline("inline-1", text, ShellBash)))
	require.NoError(t, queue.QueueExecution(device, inline("inline-2", text+" other", ShellBash)), "different text")
	require.NoError(t, queue.QueueExecution(device, inline("inline-3", text, ShellSh)), "different shell")
	assert.Equal(t, 3, queue.GetQueueDepth(device))

	err := queue.QueueExecution(device, inline("inline-4", text, ShellBash))
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrDuplicateExecution))
	assert.NotContains(t, err.Error(), text)
	assert.Equal(t, 3, queue.GetQueueDepth(device))

	library := newQueuedExec("library-1", "script-lib")
	library.Parameters = params
	require.NoError(t, queue.QueueStepExecution(NewStepCapability(), device, library))
	action := &StewardActionSpec{Verb: "service.stop", TargetKind: "service", TargetName: "spooler"}
	require.NoError(t, queue.QueueExecution(device, &QueuedExecution{
		ExecutionID: "action-1",
		Kind:        QueueKindStewardAction,
		Action:      action,
		Parameters:  params,
	}))

	store := queue.store.(*InMemoryQueueStore)
	store.mu.Lock()
	defer store.mu.Unlock()
	assert.Equal(t, ComputeParamHash("script-lib", device, params, library.Kind, nil),
		store.entries["library-1"].ParamHash)
	assert.Equal(t, ComputeParamHash("", device, params, QueueKindStewardAction, action),
		store.entries["action-1"].ParamHash)
	assert.NotEqual(t, ComputeParamHash("", device, params, "", nil),
		store.entries["inline-1"].ParamHash)
}

func TestExecutionQueue_ActiveExecution(t *testing.T) {
	queue := newTestQueue(NewExecutionMonitor(), time.Hour)
	defer queue.Stop()
	require.NoError(t, queue.QueueExecution("device-a", &QueuedExecution{
		ExecutionID: "exec-a", Shell: ShellBash, Metadata: map[string]interface{}{"job_id": "job-a"},
	}))
	requireActive := func(state QueueState) {
		t.Helper()
		qe, err := queue.ActiveExecution("device-a", "exec-a")
		require.NoError(t, err)
		require.NotNil(t, qe)
		assert.Equal(t, state, qe.State)
		assert.Equal(t, "job-a", qe.Metadata["job_id"])
	}
	requireActive(QueueStateQueued)
	_, err := queue.DequeueForDevice("device-a")
	require.NoError(t, err)
	requireActive(QueueStateDispatched)

	require.NoError(t, queue.AcknowledgeCompletion("exec-a", "device-a", QueueStateCompleted, &ExecutionResult{}))
	for _, id := range [][2]string{{"device-a", "exec-a"}, {"device-b", "exec-a"}, {"device-a", "exec-unknown"}} {
		qe, err := queue.ActiveExecution(id[0], id[1])
		require.NoError(t, err)
		assert.Nil(t, qe, "%v", id)
	}
}

func TestExecutionQueue_ActiveExecutionOfAnotherDeviceIsNotReturned(t *testing.T) {
	queue := newTestQueue(NewExecutionMonitor(), time.Hour)
	defer queue.Stop()
	require.NoError(t, queue.QueueExecution("device-a", &QueuedExecution{ExecutionID: "exec-a", Shell: ShellBash}))
	qe, err := queue.ActiveExecution("device-b", "exec-a")
	require.NoError(t, err)
	assert.Nil(t, qe)
}
