// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

const executionTestTenant = "tenant-exec"

// openSQLiteExecutionStore opens the registered sqlite provider's execution store
// over path. A second call over the same path is a new handle over the same file,
// which is what another controller node (or a restart) sees. When path does not
// exist, the store starts on a copy of emptySQLiteDatabase.
func openSQLiteExecutionStore(t *testing.T, path string) business.WorkflowExecutionStore {
	t.Helper()
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		empty, err := emptySQLiteDatabase()
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, empty, 0o600))
	}
	store, err := openSQLiteExecutions(path)
	require.NoError(t, err)
	if closer, ok := store.(io.Closer); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}
	return store
}

func openSQLiteExecutions(path string) (business.WorkflowExecutionStore, error) {
	provider, err := interfaces.GetStorageProvider("sqlite")
	if err != nil {
		return nil, err
	}
	return provider.CreateWorkflowExecutionStore(map[string]interface{}{"path": path})
}

// emptySQLiteDatabase is the content of a database file that the sqlite provider
// has opened and closed once, so its tables exist and no test has written to it.
// It is made once per test binary, because creating the tables is most of the
// cost of opening a new store.
var emptySQLiteDatabase = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "cfgms-workflow-empty-db-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "cfgms.db")
	store, err := openSQLiteExecutions(path)
	if err != nil {
		return nil, err
	}
	closer, ok := store.(io.Closer)
	if !ok {
		return nil, fmt.Errorf("%T cannot be closed", store)
	}
	// The last connection to close writes the write-ahead log into the database
	// file and removes it, so the file alone is the whole database.
	if err := closer.Close(); err != nil {
		return nil, err
	}
	if _, err := os.Stat(path + "-wal"); !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%s still has a write-ahead log (stat: %v)", path, err)
	}
	return os.ReadFile(path) // #nosec G304 -- the file this function has just written
})

func newExecutionStoreEngine(t *testing.T, store business.WorkflowExecutionStore, opts ...EngineOption) *Engine {
	t.Helper()
	all := append([]EngineOption{WithExecutionStore(store)}, opts...)
	e := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil, all...)
	t.Cleanup(e.Shutdown)
	return e
}

func execStoreCtx(tenant string) context.Context {
	return context.WithValue(context.Background(), ctxkeys.TenantID, tenant)
}

// twoStepWorkflow completes with two recorded step results.
func twoStepWorkflow(name string) Workflow {
	return Workflow{
		Name: name,
		Steps: []Step{
			{Name: "first", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Millisecond}},
			{Name: "second", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Millisecond}},
		},
	}
}

func runToCompletion(t *testing.T, e *Engine, ctx context.Context, wf Workflow) *WorkflowExecution {
	t.Helper()
	exec, err := runEdited(e, ctx, wf, nil)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 30*time.Second)
	return exec
}

func TestExecutionReadableFromSecondEngine(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "cfgms.db")
	engineA := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, path))
	engineB := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, path))

	exec := runToCompletion(t, engineA, execStoreCtx(executionTestTenant), twoStepWorkflow("shared-wf"))
	require.Equal(t, StatusCompleted, exec.GetStatus())

	onA, err := engineA.GetExecution(context.Background(), executionTestTenant, exec.ID)
	require.NoError(t, err)
	onB, err := engineB.GetExecution(context.Background(), executionTestTenant, exec.ID)
	require.NoError(t, err, "a node that never ran the workflow must still answer")

	assert.Equal(t, StatusCompleted, onB.GetStatus())
	assert.Equal(t, "shared-wf", onB.WorkflowName)
	assert.Equal(t, executionTestTenant, onB.TenantID)
	require.NotNil(t, onB.GetEndTime())
	assert.Len(t, onB.GetStepResults(), 2)
	for key, want := range onA.GetStepResults() {
		got, ok := onB.GetStepResults()[key]
		require.True(t, ok, "step %s missing on the second node", key)
		assert.Equal(t, want.Status, got.Status)
	}

	list, err := engineB.ListExecutions(context.Background(), executionTestTenant)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, exec.ID, list[0].ID)
}

func TestExecutionSurvivesEngineRestart(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "cfgms.db")
	first := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, path))
	exec := runToCompletion(t, first, execStoreCtx(executionTestTenant), twoStepWorkflow("restart-wf"))
	first.Shutdown()

	restarted := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, path))
	got, err := restarted.GetExecution(context.Background(), executionTestTenant, exec.ID)
	require.NoError(t, err)
	assert.Equal(t, StatusCompleted, got.GetStatus())
	assert.Len(t, got.GetStepResults(), 2)
}

func TestExecutionStoreIsTenantScoped(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "cfgms.db")
	engineA := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, path))
	engineB := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, path))
	exec := runToCompletion(t, engineA, execStoreCtx(executionTestTenant), twoStepWorkflow("scoped-wf"))

	for name, e := range map[string]*Engine{"owner": engineA, "other node": engineB} {
		_, err := e.GetExecution(context.Background(), "tenant-other", exec.ID)
		assert.True(t, errors.Is(err, ErrExecutionNotFound), "%s must not read another tenant's run: %v", name, err)
		list, err := e.ListExecutions(context.Background(), "tenant-other")
		require.NoError(t, err)
		assert.Empty(t, list, name)
	}
}

func TestExecutionStoreRecordsRejectedInputsRun(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "cfgms.db")
	engineA := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, path))
	engineB := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, path))

	wf := twoStepWorkflow("inputs-wf")
	wf.Inputs = []InputSpec{{Name: "required_in", Type: "string", Required: true}}
	exec, err := runEdited(engineA, execStoreCtx(executionTestTenant), wf, nil)
	require.Error(t, err)
	require.NotNil(t, exec)

	got, err := engineB.GetExecution(context.Background(), executionTestTenant, exec.ID)
	require.NoError(t, err)
	assert.Equal(t, StatusFailed, got.GetStatus())
	assert.NotEmpty(t, got.GetError())
}

// TestExecutionStoreDoesNotPersistVariables proves resolved run variables, which may
// carry secrets, never reach the store — not in the payload and not through the
// variable state a failure attaches.
func TestExecutionStoreDoesNotPersistVariables(t *testing.T) {
	t.Parallel()
	store := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	e := newExecutionStoreEngine(t, store)

	wf := Workflow{
		Name:      "secret-vars-wf",
		Variables: map[string]interface{}{"api_token": "sentinel-secret-value"},
		Steps:     []Step{{Name: "boom", Type: StepTypeTask, Module: "no-such-module"}},
	}
	exec := runToCompletion(t, e, execStoreCtx(executionTestTenant), wf)
	require.Equal(t, StatusFailed, exec.GetStatus())

	rec, err := store.Get(context.Background(), executionTestTenant, exec.ID)
	require.NoError(t, err)
	assert.NotContains(t, string(rec.Payload), "sentinel-secret-value")
	assert.Equal(t, "failed", rec.Status)
	assert.True(t, json.Valid(rec.Payload))
}

// The error of a condition that cannot be evaluated names the expression as the workflow
// has it, not with the values of the run in it.
func TestExecutionStoreKeepsConditionErrorsWithoutValues(t *testing.T) {
	t.Parallel()
	store := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	e := newExecutionStoreEngine(t, store)
	for name, expression := range map[string]string{
		"placeholder": "${zone}", "template": "{{ .zone }}", "part": "!${zone} && true",
	} {
		t.Run(name, func(t *testing.T) {
			exec := runToCompletion(t, e, execStoreCtx(executionTestTenant), Workflow{
				Name:      "condition-error-" + name,
				Variables: map[string]interface{}{"zone": "sentinel-parameter-value"},
				Steps: []Step{{Name: "check", Type: StepTypeConditional,
					Condition: &Condition{Type: ConditionTypeExpression, Expression: expression},
					Steps:     []Step{{Name: "wait", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Millisecond}}}}},
			})
			require.Equal(t, StatusFailed, exec.GetStatus())

			rec, err := store.Get(context.Background(), executionTestTenant, exec.ID)
			require.NoError(t, err)
			assert.NotContains(t, string(rec.Payload), "sentinel-parameter-value")
			back, err := executionFromRecord(rec)
			require.NoError(t, err)
			assert.Contains(t, back.GetError(), "unable to parse expression as written: "+expression)
		})
	}
}

// A person's signature over a run names the parameter values of the run. The stored
// execution keeps the origin without the signature; the live run keeps it, because the
// script step that queues the run reads it.
func TestExecutionStoreDoesNotPersistSignedParameters(t *testing.T) {
	t.Parallel()
	store := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	e := newExecutionStoreEngine(t, store)
	signature := &business.RunSignature{ScriptID: "inventory", Nonce: "n-1",
		Parameters: map[string]string{"zone": "sentinel-parameter-value"}}
	origin := business.RunOrigin{Kind: business.RunOriginPerson, ID: "acct-alice", RunSignature: signature,
		By: &business.RunOrigin{Kind: business.RunOriginPerson, ID: "acct-bob", RunSignature: signature}}
	ctx := WithRunRecord(execStoreCtx(executionTestTenant), RunRecord{
		StartedBy: RunInitiator{Kind: RunInitiatorUser, ID: "acct-alice"}, Origin: &origin})
	exec := runToCompletion(t, e, ctx, twoStepWorkflow("signed-run-wf"))

	rec, err := store.Get(context.Background(), executionTestTenant, exec.ID)
	require.NoError(t, err)
	assert.NotContains(t, string(rec.Payload), "sentinel-parameter-value")
	assert.NotContains(t, string(rec.Payload), "run_signature")

	back, err := executionFromRecord(rec)
	require.NoError(t, err)
	stored, named := back.Record.RunOrigin()
	require.True(t, named)
	assert.Equal(t, business.RunOrigin{Kind: business.RunOriginPerson, ID: "acct-alice",
		By: &business.RunOrigin{Kind: business.RunOriginPerson, ID: "acct-bob"}}, stored)

	live, _ := exec.Record.RunOrigin()
	assert.Equal(t, signature, live.RunSignature, "the live run keeps the signature")
	assert.Equal(t, signature, live.By.RunSignature)
}

func TestExecutionRetentionBoundsTerminalRecords(t *testing.T) {
	t.Parallel()
	store := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	e := newExecutionStoreEngine(t, store, WithExecutionRetention(2))

	var last *WorkflowExecution
	for i := 0; i < 4; i++ {
		last = runToCompletion(t, e, execStoreCtx(executionTestTenant), twoStepWorkflow("retained-wf"))
		time.Sleep(2 * time.Millisecond) // distinct start times
	}
	// Pruning runs just after Done closes, so retention is eventual.
	var recs []*business.WorkflowExecutionRecord
	require.Eventually(t, func() bool {
		var err error
		recs, err = store.List(context.Background(), executionTestTenant, "", 0)
		return err == nil && len(recs) == 2
	}, 30*time.Second, 10*time.Millisecond, "only the newest two terminal executions are retained")
	assert.Equal(t, last.ID, recs[0].ExecutionID)
}

func TestExecutionRetentionDefault(t *testing.T) {
	assert.Equal(t, 1000, DefaultExecutionRetention)
	e := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	t.Cleanup(e.Shutdown)
	assert.Equal(t, DefaultExecutionRetention, e.executionRetention)
	WithExecutionRetention(5)(e)
	assert.Equal(t, 5, e.executionRetention)
	WithExecutionRetention(0)(e)
	assert.Equal(t, 5, e.executionRetention, "a non-positive limit is ignored")
}

// failingExecutionStore always fails, to prove a store outage never fails a run.
type failingExecutionStore struct{ saves atomic.Int64 }

func (f *failingExecutionStore) Save(context.Context, *business.WorkflowExecutionRecord) error {
	f.saves.Add(1)
	return errors.New("store unavailable\ninjected")
}
func (f *failingExecutionStore) Get(context.Context, string, string) (*business.WorkflowExecutionRecord, error) {
	return nil, errors.New("store unavailable")
}
func (f *failingExecutionStore) List(context.Context, string, string, int) ([]*business.WorkflowExecutionRecord, error) {
	return nil, errors.New("store unavailable")
}
func (f *failingExecutionStore) Prune(context.Context, string, int) (int, error) {
	return 0, errors.New("store unavailable")
}

func TestExecutionStoreWriteFailureNeverFailsRun(t *testing.T) {
	failing := &failingExecutionStore{}
	e := newExecutionStoreEngine(t, failing)

	exec := runToCompletion(t, e, execStoreCtx(executionTestTenant), twoStepWorkflow("failing-store-wf"))
	assert.Equal(t, StatusCompleted, exec.GetStatus())
	assert.Greater(t, failing.saves.Load(), int64(0), "the engine must have attempted to persist")

	// The live in-memory state still answers while the store is down.
	got, err := e.GetExecution(context.Background(), executionTestTenant, exec.ID)
	require.NoError(t, err)
	assert.Equal(t, StatusCompleted, got.GetStatus())

	// An id the node does not own surfaces the store failure, not "not found".
	_, err = e.GetExecution(context.Background(), executionTestTenant, "unknown")
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrExecutionNotFound))
}

// The last snapshot of a run that the store refused is stored once the store takes it
// again. A shutdown in between tries once more and does not wait on.
func TestTerminalSnapshotIsStoredOnceTheStoreRecovers(t *testing.T) {
	t.Parallel()
	for _, shutdown := range []bool{false, true} {
		t.Run(fmt.Sprintf("shutdown=%t", shutdown), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cfgms.db")
			store := openSQLiteExecutionStore(t, path)
			db, err := sqlitefile.Open(path)
			require.NoError(t, err)
			t.Cleanup(func() { _ = db.Close() })
			for _, event := range []string{"INSERT", "UPDATE"} {
				_, err = db.Exec(`CREATE TRIGGER refuse_` + event + ` BEFORE ` + event + ` ON workflow_executions
					WHEN NEW.status = 'completed' BEGIN SELECT RAISE(ABORT, 'refused'); END`)
				require.NoError(t, err)
			}
			e := newExecutionStoreEngine(t, store)
			e.terminalSavePause = 10 * time.Millisecond
			if shutdown {
				e.terminalSavePause = time.Hour
			}

			exec := runToCompletion(t, e, execStoreCtx(executionTestTenant), twoStepWorkflow("recovering-store-wf"))
			stored := func() string {
				rec, err := store.Get(context.Background(), executionTestTenant, exec.ID)
				require.NoError(t, err)
				return rec.Status
			}
			require.Equal(t, string(StatusRunning), stored())
			for _, event := range []string{"INSERT", "UPDATE"} {
				_, err = db.Exec(`DROP TRIGGER refuse_` + event)
				require.NoError(t, err)
			}
			if shutdown {
				e.Shutdown()
				assert.Equal(t, string(StatusCompleted), stored())
				return
			}
			require.Eventually(t, func() bool { return stored() == string(StatusCompleted) }, 30*time.Second, 10*time.Millisecond)
		})
	}
}

func TestGetExecutionWithoutStoreIsNodeLocal(t *testing.T) {
	e := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	t.Cleanup(e.Shutdown)
	exec := runToCompletion(t, e, execStoreCtx(executionTestTenant), twoStepWorkflow("local-wf"))

	_, err := e.GetExecution(context.Background(), executionTestTenant, exec.ID)
	require.NoError(t, err)
	_, err = e.GetExecution(context.Background(), "tenant-other", exec.ID)
	assert.True(t, errors.Is(err, ErrExecutionNotFound))
	_, err = e.GetExecution(context.Background(), executionTestTenant, "missing")
	assert.True(t, errors.Is(err, ErrExecutionNotFound))
}

func TestCancelExecutionOfUnownedRecordIsNotFound(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "cfgms.db")
	store := openSQLiteExecutionStore(t, path)
	require.NoError(t, store.Save(context.Background(), &business.WorkflowExecutionRecord{
		TenantID: executionTestTenant, ExecutionID: "exec-elsewhere", WorkflowName: "wf",
		Status: "running", StartTime: time.Now().UTC(), Payload: []byte(`{}`),
	}))
	e := newExecutionStoreEngine(t, store)

	got, err := e.GetExecution(context.Background(), executionTestTenant, "exec-elsewhere")
	require.NoError(t, err)
	assert.Equal(t, StatusRunning, got.GetStatus())
	assert.True(t, errors.Is(e.CancelExecution("exec-elsewhere"), ErrExecutionNotFound))
}

// countingExecutionStore records every Save/Prune against a real store.
type countingExecutionStore struct {
	business.WorkflowExecutionStore
	writes atomic.Int64
}

func (c *countingExecutionStore) Save(ctx context.Context, r *business.WorkflowExecutionRecord) error {
	c.writes.Add(1)
	return c.WorkflowExecutionStore.Save(ctx, r)
}

func (c *countingExecutionStore) Prune(ctx context.Context, tenant string, keep int) (int, error) {
	c.writes.Add(1)
	return c.WorkflowExecutionStore.Prune(ctx, tenant, keep)
}

// TestExecutionShutdownStopsStoreWrites proves Shutdown cancels in-flight runs and
// waits for them, so nothing writes to the store (or its file) afterwards.
func TestExecutionShutdownStopsStoreWrites(t *testing.T) {
	store := &countingExecutionStore{WorkflowExecutionStore: openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))}
	e := newExecutionStoreEngine(t, store)

	wf := Workflow{Name: "long-wf", Steps: []Step{
		{Name: "slow", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Minute}},
	}}
	exec, err := runEdited(e, execStoreCtx(executionTestTenant), wf, nil)
	require.NoError(t, err)

	e.Shutdown()
	select {
	case <-exec.Done:
	default:
		t.Fatal("Shutdown returned while the run was still in flight")
	}
	after := store.writes.Load()
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, after, store.writes.Load(), "no store write may happen after Shutdown")
}

// slowTerminalStore wraps a real execution store. It delays the terminal Save,
// recording when that write finished, and holds every Prune until the test
// releases it, so a Done that waited on retention pruning could never close.
type slowTerminalStore struct {
	business.WorkflowExecutionStore
	saveDelay     time.Duration
	releasePrune  chan struct{}
	terminalSaved atomic.Bool
}

func (s *slowTerminalStore) Save(ctx context.Context, rec *business.WorkflowExecutionRecord) error {
	if !business.IsTerminalWorkflowExecutionStatus(rec.Status) {
		return s.WorkflowExecutionStore.Save(ctx, rec)
	}
	time.Sleep(s.saveDelay)
	err := s.WorkflowExecutionStore.Save(ctx, rec)
	s.terminalSaved.Store(err == nil)
	return err
}

func (s *slowTerminalStore) Prune(ctx context.Context, tenantID string, keep int) (int, error) {
	select {
	case <-s.releasePrune:
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	return s.WorkflowExecutionStore.Prune(ctx, tenantID, keep)
}

func TestDoneClosesAfterDurableTerminalWriteNotAfterPrune(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cfgms.db")
	slow := &slowTerminalStore{
		WorkflowExecutionStore: openSQLiteExecutionStore(t, path),
		saveDelay:              300 * time.Millisecond,
		releasePrune:           make(chan struct{}),
	}
	engine := newExecutionStoreEngine(t, slow)
	// Registered after the engine, so it runs before engine.Shutdown (cleanups are
	// LIFO) and the held Prune can finish instead of blocking Shutdown.
	var release sync.Once
	releasePrune := func() { release.Do(func() { close(slow.releasePrune) }) }
	t.Cleanup(releasePrune)

	start := time.Now()
	exec, err := runEdited(engine, execStoreCtx(executionTestTenant), twoStepWorkflow("slow-wf"), nil)
	require.NoError(t, err)

	// Every Prune is held until releasePrune, so Done can only close here if it
	// does not wait for retention pruning. The timeout is a deadlock guard, not
	// a measurement: Done never closes while Prune is held if it depends on it.
	select {
	case <-exec.Done:
	case <-time.After(30 * time.Second):
		t.Fatalf("Done still open while retention pruning is held, status: %s", exec.GetStatus())
	}
	assert.GreaterOrEqual(t, time.Since(start), slow.saveDelay, "Done closed before the slowed store write")
	assert.True(t, slow.terminalSaved.Load(), "Done closed before the terminal write was durable")
	releasePrune()

	fresh := newExecutionStoreEngine(t, openSQLiteExecutionStore(t, path))
	got, err := fresh.GetExecution(context.Background(), executionTestTenant, exec.ID)
	require.NoError(t, err)
	assert.Equal(t, StatusCompleted, got.GetStatus())
}
