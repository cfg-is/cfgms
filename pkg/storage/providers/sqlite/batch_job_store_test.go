// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// newTestBatchJobStore obtains a BatchJobStore through the provider's creator
// on a file at path, closing it when the test ends.
func newTestBatchJobStore(t *testing.T, path string) business.BatchJobStore {
	t.Helper()
	store, err := (&SQLiteProvider{}).CreateBatchJobStore(map[string]interface{}{"path": path})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// TestSQLiteBatchJobStore_Contract runs the shared BatchJobStore contract against
// the store the provider creates. Run with -race to check concurrent access.
func TestSQLiteBatchJobStore_Contract(t *testing.T) {
	store := newTestBatchJobStore(t, filepath.Join(t.TempDir(), "batch_jobs.db"))
	// business.BatchJobStoreContract calls Initialize and Close itself.
	business.BatchJobStoreContract(t, store)
}

// inMemoryBatchJobStoreConfigs are the two provider configs that open an
// in-memory database: no path (getPath answers ":memory:") and a named
// mode=memory path, the form pkg/testing.SetupTestStorage passes.
func inMemoryBatchJobStoreConfigs() map[string]map[string]interface{} {
	return map[string]map[string]interface{}{
		"no path":          {},
		"mode=memory path": {"path": "file:batch-job-store-test?mode=memory"},
	}
}

// TestSQLiteBatchJobStore_InMemoryDSN runs the shared contract against the store
// the provider creates on an in-memory database. SQLite gives every pooled
// connection to such a DSN its own empty database, so a store that lets the pool
// open a second connection reads "no such table" from it.
func TestSQLiteBatchJobStore_InMemoryDSN(t *testing.T) {
	for name, cfg := range inMemoryBatchJobStoreConfigs() {
		t.Run(name, func(t *testing.T) {
			store, err := (&SQLiteProvider{}).CreateBatchJobStore(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			// business.BatchJobStoreContract calls Initialize and Close itself.
			business.BatchJobStoreContract(t, store)
		})
	}
}

// TestSQLiteBatchJobStore_InMemoryDSN_ConcurrentReadsAndWrites lists, reads and
// writes jobs with steps from several goroutines at once on an in-memory
// database. Every call must see the one database the store created its tables in.
func TestSQLiteBatchJobStore_InMemoryDSN_ConcurrentReadsAndWrites(t *testing.T) {
	const (
		jobCount   = 4
		workers    = 8
		iterations = 25
	)
	for name, cfg := range inMemoryBatchJobStoreConfigs() {
		t.Run(name, func(t *testing.T) {
			store, err := (&SQLiteProvider{}).CreateBatchJobStore(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			ctx := context.Background()

			now := time.Now().UTC().Truncate(time.Millisecond)
			for i := 0; i < jobCount; i++ {
				require.NoError(t, store.CreateBatchJob(ctx, &business.BatchJob{
					ID:       fmt.Sprintf("mem-job-%d", i),
					TenantID: "tenant-mem",
					Selector: "all",
					Config:   business.BatchJobConfig{BatchSize: 1},
					Targets:  []string{"s-1", "s-2"},
					Status:   business.BatchJobStatusRunning,
					Steps: []business.BatchStep{
						{Index: 0, StewardIDs: []string{"s-1"}, Status: business.BatchStepStatusCompleted},
						{Index: 1, StewardIDs: []string{"s-2"}, Status: business.BatchStepStatusRunning},
					},
					CreatedAt: now.Add(time.Duration(i) * time.Second),
					UpdatedAt: now.Add(time.Duration(i) * time.Second),
				}))
			}

			errs := make(chan error, workers)
			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func(w int) {
					defer wg.Done()
					errs <- inMemoryBatchJobWorkload(ctx, store, w, iterations, jobCount)
				}(w)
			}
			// A store that runs a statement under open rows waits on its one
			// connection for ever; fail instead of hanging to the package timeout.
			done := make(chan struct{})
			go func() {
				wg.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(time.Minute):
				t.Fatal("workers did not finish: a store call is waiting on the single in-memory connection")
			}
			close(errs)
			for err := range errs {
				require.NoError(t, err)
			}
		})
	}
}

// inMemoryBatchJobWorkload is one goroutine of the concurrent test: it lists all
// jobs both ways, reads one job and rewrites one of its steps, and returns the
// first error or the first read that does not show every job with both steps.
func inMemoryBatchJobWorkload(ctx context.Context, store business.BatchJobStore, worker, iterations, jobCount int) error {
	for i := 0; i < iterations; i++ {
		id := fmt.Sprintf("mem-job-%d", (worker+i)%jobCount)
		all, err := store.ListBatchJobs(ctx, "", 0, 0)
		if err != nil {
			return fmt.Errorf("ListBatchJobs: %w", err)
		}
		byTenant, err := store.ListBatchJobsByTenant(ctx, "tenant-mem")
		if err != nil {
			return fmt.Errorf("ListBatchJobsByTenant: %w", err)
		}
		one, err := store.GetBatchJob(ctx, id)
		if err != nil {
			return fmt.Errorf("GetBatchJob: %w", err)
		}
		for _, jobs := range [][]*business.BatchJob{all, byTenant, {one}} {
			if err := requireJobsWithTwoSteps(jobs); err != nil {
				return err
			}
		}
		if len(all) != jobCount || len(byTenant) != jobCount {
			return fmt.Errorf("listed %d and %d jobs, want %d", len(all), len(byTenant), jobCount)
		}
		step := business.BatchStep{Index: 1, StewardIDs: []string{"s-2"}, Status: business.BatchStepStatusCompleted}
		if err := store.UpdateBatchStep(ctx, id, step); err != nil {
			return fmt.Errorf("UpdateBatchStep: %w", err)
		}
	}
	return nil
}

func requireJobsWithTwoSteps(jobs []*business.BatchJob) error {
	for _, job := range jobs {
		if len(job.Steps) != 2 {
			return fmt.Errorf("job %s has %d steps, want 2", job.ID, len(job.Steps))
		}
	}
	return nil
}

// TestSQLiteBatchJobStore_SurvivesReopen writes a job with two steps through one
// store, closes it, and reads the job back unchanged through a second store on
// the same file.
func TestSQLiteBatchJobStore_SurvivesReopen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "batch_jobs.db")
	ctx := context.Background()

	// Times are truncated to milliseconds so the comparison does not depend on
	// the driver keeping nanosecond precision; every field is still compared.
	base := time.Now().UTC().Truncate(time.Millisecond)
	started0 := base.Add(1 * time.Second)
	completed0 := base.Add(2 * time.Second)
	started1 := base.Add(3 * time.Second)

	want := &business.BatchJob{
		ID:             "reopen-job-1",
		TenantID:       "tenant-reopen",
		Selector:       "tag:prod",
		Config:         business.BatchJobConfig{BatchSize: 2, PreviousConfigRef: "cfg-v7"},
		Targets:        []string{"s-1", "s-2", "s-3"},
		Status:         business.BatchJobStatusRunning,
		ControlActions: []business.BatchJobControlAction{},
		Steps: []business.BatchStep{
			{
				Index:         0,
				StewardIDs:    []string{"s-1", "s-2"},
				Status:        business.BatchStepStatusFailed,
				StartedAt:     &started0,
				CompletedAt:   &completed0,
				FailedIDs:     []string{"s-2"},
				RollbackJobID: "rollback-job-0",
			},
			{
				Index:         1,
				StewardIDs:    []string{"s-3"},
				Status:        business.BatchStepStatusRunning,
				StartedAt:     &started1,
				CompletedAt:   nil,
				FailedIDs:     []string{},
				RollbackJobID: "",
			},
		},
		CreatedAt:   base,
		UpdatedAt:   base.Add(500 * time.Millisecond),
		InitiatedBy: "operator@example.com",
	}

	first, err := (&SQLiteProvider{}).CreateBatchJobStore(map[string]interface{}{"path": path})
	require.NoError(t, err)
	require.NoError(t, first.CreateBatchJob(ctx, want))
	require.NoError(t, first.Close())

	second := newTestBatchJobStore(t, path)
	got, err := second.GetBatchJob(ctx, want.ID)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

// TestSQLiteBatchJobStore_JobWithoutStepsHasEmptySteps proves a job without
// steps comes back with an empty, non-nil Steps slice, so it serialises to
// JSON as [] rather than null.
func TestSQLiteBatchJobStore_JobWithoutStepsHasEmptySteps(t *testing.T) {
	store := newTestBatchJobStore(t, filepath.Join(t.TempDir(), "batch_jobs.db"))
	ctx := context.Background()

	job := &business.BatchJob{
		ID:        "no-steps-job",
		TenantID:  "tenant-empty",
		Selector:  "all",
		Config:    business.BatchJobConfig{BatchSize: 1},
		Targets:   []string{"s-1"},
		Status:    business.BatchJobStatusPending,
		CreatedAt: time.Now().UTC().Truncate(time.Millisecond),
		UpdatedAt: time.Now().UTC().Truncate(time.Millisecond),
	}
	require.NoError(t, store.CreateBatchJob(ctx, job))

	got, err := store.GetBatchJob(ctx, job.ID)
	require.NoError(t, err)
	require.NotNil(t, got.Steps, "GetBatchJob must return non-nil Steps")
	assert.Empty(t, got.Steps)

	list, err := store.ListBatchJobs(ctx, job.TenantID, 10, 0)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.NotNil(t, list[0].Steps, "ListBatchJobs must return non-nil Steps")
	assert.Empty(t, list[0].Steps)
}

// TestSQLiteBatchJobStore_ListOrderIsTotal proves ListBatchJobs orders jobs that
// share a CreatedAt by id descending, so offset paging returns each job once.
func TestSQLiteBatchJobStore_ListOrderIsTotal(t *testing.T) {
	store := newTestBatchJobStore(t, filepath.Join(t.TempDir(), "batch_jobs.db"))
	ctx := context.Background()
	const tenant = "tenant-order"

	same := time.Now().UTC().Truncate(time.Millisecond)
	later := same.Add(time.Minute)

	// Inserted in an order that is neither ascending nor descending by id, so
	// insertion order cannot pass for the id tie-break.
	for _, j := range []struct {
		id      string
		created time.Time
	}{
		{"job-b", same},
		{"job-d", later},
		{"job-a", same},
		{"job-c", same},
	} {
		require.NoError(t, store.CreateBatchJob(ctx, &business.BatchJob{
			ID:        j.id,
			TenantID:  tenant,
			Selector:  "all",
			Config:    business.BatchJobConfig{BatchSize: 1},
			Targets:   []string{},
			Status:    business.BatchJobStatusPending,
			CreatedAt: j.created,
			UpdatedAt: j.created,
		}))
	}

	all, err := store.ListBatchJobs(ctx, tenant, 10, 0)
	require.NoError(t, err)
	assert.Equal(t, []string{"job-d", "job-c", "job-b", "job-a"}, batchJobIDs(all))

	page1, err := store.ListBatchJobs(ctx, tenant, 2, 0)
	require.NoError(t, err)
	page2, err := store.ListBatchJobs(ctx, tenant, 2, 2)
	require.NoError(t, err)
	assert.Equal(t, []string{"job-d", "job-c", "job-b", "job-a"},
		append(batchJobIDs(page1), batchJobIDs(page2)...))

	// The cross-tenant branch (empty tenantID) uses the same total order.
	global, err := store.ListBatchJobs(ctx, "", 10, 0)
	require.NoError(t, err)
	assert.Equal(t, []string{"job-d", "job-c", "job-b", "job-a"}, batchJobIDs(global))
}

// TestSQLiteProvider_CreateBatchJobStore_OpenFailure proves a path whose parent
// directory cannot be created is reported, and no half-open store is returned.
func TestSQLiteProvider_CreateBatchJobStore_OpenFailure(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "not-a-dir")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0o600))

	store, err := (&SQLiteProvider{}).CreateBatchJobStore(map[string]interface{}{
		"path": filepath.Join(blocker, "sub", "batch_jobs.db"),
	})
	require.Error(t, err)
	assert.Nil(t, store)
}

func batchJobIDs(jobs []*business.BatchJob) []string {
	ids := make([]string, 0, len(jobs))
	for _, j := range jobs {
		ids = append(ids, j.ID)
	}
	return ids
}

// createOrderedBatchJobs stores one job per id, each a minute later than the
// previous, and returns the ids newest first (the ListBatchJobs order).
func createOrderedBatchJobs(t *testing.T, store business.BatchJobStore, tenant string, ids ...string) []string {
	t.Helper()
	base := time.Now().UTC().Truncate(time.Millisecond)
	newestFirst := make([]string, len(ids))
	for i, id := range ids {
		created := base.Add(time.Duration(i) * time.Minute)
		require.NoError(t, store.CreateBatchJob(context.Background(), &business.BatchJob{
			ID:        id,
			TenantID:  tenant,
			Selector:  "all",
			Config:    business.BatchJobConfig{BatchSize: 1},
			Targets:   []string{},
			Status:    business.BatchJobStatusPending,
			CreatedAt: created,
			UpdatedAt: created,
		}))
		newestFirst[len(ids)-1-i] = id
	}
	return newestFirst
}

// TestSQLiteBatchJobStore_ListLimitAndOffsetBounds proves limit <= 0 means no
// limit and a negative offset means 0, as in the memory and PostgreSQL stores.
func TestSQLiteBatchJobStore_ListLimitAndOffsetBounds(t *testing.T) {
	store := newTestBatchJobStore(t, filepath.Join(t.TempDir(), "batch_jobs.db"))
	ctx := context.Background()
	const tenant = "tenant-bounds"
	want := createOrderedBatchJobs(t, store, tenant, "job-1", "job-2", "job-3")

	zero, err := store.ListBatchJobs(ctx, "", 0, 0)
	require.NoError(t, err)
	assert.Equal(t, want, batchJobIDs(zero), "limit 0 must mean no limit")

	negative, err := store.ListBatchJobs(ctx, "", -5, 0)
	require.NoError(t, err)
	assert.Equal(t, want, batchJobIDs(negative), "negative limit must mean no limit")

	negOffset, err := store.ListBatchJobs(ctx, "", 2, -1)
	require.NoError(t, err)
	assert.Equal(t, want[:2], batchJobIDs(negOffset), "negative offset must mean 0")

	tenantTail, err := store.ListBatchJobs(ctx, tenant, 0, 1)
	require.NoError(t, err)
	assert.Equal(t, want[1:], batchJobIDs(tenantTail), "limit 0 with offset 1 must skip only the first job")
}

// TestSQLiteBatchJobStore_CreateNilJob proves a nil job is refused with an
// error rather than dereferenced.
func TestSQLiteBatchJobStore_CreateNilJob(t *testing.T) {
	store := newTestBatchJobStore(t, filepath.Join(t.TempDir(), "batch_jobs.db"))
	err := store.CreateBatchJob(context.Background(), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "batch job cannot be nil")
}

// TestSQLiteBatchJobStore_StepsReturnInIndexOrder proves steps come back in
// index order regardless of the order their rows were written in.
func TestSQLiteBatchJobStore_StepsReturnInIndexOrder(t *testing.T) {
	store := newTestBatchJobStore(t, filepath.Join(t.TempDir(), "batch_jobs.db"))
	ctx := context.Background()
	const tenant = "tenant-steps"
	now := time.Now().UTC().Truncate(time.Millisecond)

	// Job 1: steps handed to CreateBatchJob as index 1, then index 0.
	require.NoError(t, store.CreateBatchJob(ctx, &business.BatchJob{
		ID: "job-reversed", TenantID: tenant, Selector: "all",
		Config: business.BatchJobConfig{BatchSize: 1}, Targets: []string{"s-0", "s-1"},
		Status: business.BatchJobStatusRunning, CreatedAt: now, UpdatedAt: now,
		Steps: []business.BatchStep{
			{Index: 1, StewardIDs: []string{"s-1"}, Status: business.BatchStepStatusPending},
			{Index: 0, StewardIDs: []string{"s-0"}, Status: business.BatchStepStatusRunning},
		},
	}))

	// Job 2: step 0 is rewritten after step 1 exists; the store deletes and
	// re-inserts the row, so step 0's row is written after step 1's.
	later := now.Add(time.Minute)
	require.NoError(t, store.CreateBatchJob(ctx, &business.BatchJob{
		ID: "job-rewritten", TenantID: tenant, Selector: "all",
		Config: business.BatchJobConfig{BatchSize: 1}, Targets: []string{"s-0", "s-1"},
		Status: business.BatchJobStatusRunning, CreatedAt: later, UpdatedAt: later,
		Steps: []business.BatchStep{
			{Index: 0, StewardIDs: []string{"s-0"}, Status: business.BatchStepStatusPending},
			{Index: 1, StewardIDs: []string{"s-1"}, Status: business.BatchStepStatusPending},
		},
	}))
	require.NoError(t, store.UpdateBatchStep(ctx, "job-rewritten", business.BatchStep{
		Index: 0, StewardIDs: []string{"s-0"}, Status: business.BatchStepStatusCompleted,
	}))

	for _, id := range []string{"job-reversed", "job-rewritten"} {
		got, err := store.GetBatchJob(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, []int{0, 1}, batchStepIndexes(got.Steps), "GetBatchJob %s", id)
	}

	listed, err := store.ListBatchJobs(ctx, tenant, 0, 0)
	require.NoError(t, err)
	require.Len(t, listed, 2)
	for _, j := range listed {
		assert.Equal(t, []int{0, 1}, batchStepIndexes(j.Steps), "ListBatchJobs %s", j.ID)
	}

	byTenant, err := store.ListBatchJobsByTenant(ctx, tenant)
	require.NoError(t, err)
	require.Len(t, byTenant, 2)
	for _, j := range byTenant {
		assert.Equal(t, []int{0, 1}, batchStepIndexes(j.Steps), "ListBatchJobsByTenant %s", j.ID)
	}
}

// TestSQLiteBatchJobStore_CreateRejectsDuplicateStepIndex proves the create is
// one transaction: a duplicate step index refuses the job and stores nothing.
func TestSQLiteBatchJobStore_CreateRejectsDuplicateStepIndex(t *testing.T) {
	store := newTestBatchJobStore(t, filepath.Join(t.TempDir(), "batch_jobs.db"))
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)

	err := store.CreateBatchJob(ctx, &business.BatchJob{
		ID: "job-dup-step", TenantID: "tenant-dup", Selector: "all",
		Config: business.BatchJobConfig{BatchSize: 1}, Targets: []string{"s-0", "s-1"},
		Status: business.BatchJobStatusPending, CreatedAt: now, UpdatedAt: now,
		Steps: []business.BatchStep{
			{Index: 0, StewardIDs: []string{"s-0"}, Status: business.BatchStepStatusPending},
			{Index: 0, StewardIDs: []string{"s-1"}, Status: business.BatchStepStatusPending},
		},
	})
	require.Error(t, err)

	_, err = store.GetBatchJob(ctx, "job-dup-step")
	assert.ErrorIs(t, err, business.ErrBatchJobNotFound)
}

func batchStepIndexes(steps []business.BatchStep) []int {
	idx := make([]int, 0, len(steps))
	for _, s := range steps {
		idx = append(idx, s.Index)
	}
	return idx
}

// TestSQLiteBatchJobStore_BusyTimeoutOnEveryPooledConnection takes several
// pooled connections at once from a file-backed store and reads the lock wait
// and journal mode on each. A pragma run by one Exec reaches only the connection
// that ran it, so every connection the pool opens must carry both.
func TestSQLiteBatchJobStore_BusyTimeoutOnEveryPooledConnection(t *testing.T) {
	store, err := NewBatchJobStoreSQLFromDSN("file:" + filepath.Join(t.TempDir(), "batch_pragmas.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	require.NoError(t, store.Initialize(ctx))

	for i, c := range takeBatchJobConns(t, store.db, 4) {
		var timeout int
		var mode string
		if assert.NoError(t, c.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&timeout), "connection %d", i) {
			assert.Equal(t, int(sqlitefile.LockWait.Milliseconds()), timeout, "connection %d busy_timeout", i)
		}
		if assert.NoError(t, c.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode), "connection %d", i) {
			assert.Equal(t, "wal", mode, "connection %d journal_mode", i)
		}
	}
}

// takeBatchJobConns takes n connections from db, all held at the same time, and
// closes them when the test ends.
func takeBatchJobConns(t *testing.T, db *sql.DB, n int) []*sql.Conn {
	t.Helper()
	conns := make([]*sql.Conn, 0, n)
	t.Cleanup(func() {
		for _, c := range conns {
			_ = c.Close()
		}
	})
	for len(conns) < n {
		c, err := db.Conn(context.Background())
		require.NoError(t, err)
		conns = append(conns, c)
	}
	return conns
}

// TestSQLiteBatchJobStore_WriteWaitsForWriteLock holds the write lock from an
// independent pool while goroutines update a step of a different job each. Every
// update must wait for the lock and succeed once it is released, not fail at
// once with SQLITE_BUSY.
func TestSQLiteBatchJobStore_WriteWaitsForWriteLock(t *testing.T) {
	const jobs = 8
	path := filepath.Join(t.TempDir(), "batch_lock.db")
	created := newTestBatchJobStore(t, path)
	store, ok := created.(*SQLiteBatchJobStore)
	require.True(t, ok, "CreateBatchJobStore returned %T", created)
	ctx := context.Background()
	ids := createPendingStepJobs(t, store, jobs, 1)

	lockConn := beginImmediateOn(t, path)
	errs := make(chan error, jobs)
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Add(1)
		go func(i int, id string) {
			defer wg.Done()
			errs <- store.UpdateBatchStep(ctx, id, business.BatchStep{
				Index: 0, StewardIDs: []string{"s-0"}, Status: business.BatchStepStatusCompleted,
				FailedIDs: []string{fmt.Sprintf("failed-%d", i)}, RollbackJobID: "rollback-" + id,
			})
		}(i, id)
	}

	// A writer waiting in SQLite's busy handler holds a pooled connection, so the
	// lock is released only once every writer is inside its write.
	allWaiting := assert.Eventually(t, func() bool { return store.db.Stats().InUse == jobs },
		10*time.Second, 5*time.Millisecond, "writers did not all wait for the write lock")
	time.Sleep(200 * time.Millisecond)
	if allWaiting {
		assert.Equal(t, jobs, store.db.Stats().InUse, "a writer returned while the write lock was held")
	}
	_, err := lockConn.ExecContext(ctx, "ROLLBACK")
	require.NoError(t, err)
	require.NoError(t, lockConn.Close())

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Minute):
		t.Fatal("step updates did not finish after the write lock was released")
	}
	close(errs)
	for err := range errs {
		assert.NoError(t, err)
	}

	for i, id := range ids {
		job, err := store.GetBatchJob(ctx, id)
		require.NoError(t, err)
		require.Len(t, job.Steps, 1, "job %s steps", id)
		assert.Equal(t, business.BatchStepStatusCompleted, job.Steps[0].Status, "job %s status", id)
		assert.Equal(t, []string{fmt.Sprintf("failed-%d", i)}, job.Steps[0].FailedIDs, "job %s failed IDs", id)
		assert.Equal(t, "rollback-"+id, job.Steps[0].RollbackJobID, "job %s rollback job", id)
	}
}

// createPendingStepJobs stores n running jobs in one tenant, each with steps
// pending steps at indexes 0..steps-1, and returns their IDs in creation order.
func createPendingStepJobs(t *testing.T, store business.BatchJobStore, n, steps int) []string {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Millisecond)
	ids := make([]string, 0, n)
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("lock-job-%d", i)
		pending := make([]business.BatchStep, 0, steps)
		for k := 0; k < steps; k++ {
			pending = append(pending, business.BatchStep{Index: k, StewardIDs: []string{fmt.Sprintf("s-%d", k)}, Status: business.BatchStepStatusPending})
		}
		require.NoError(t, store.CreateBatchJob(context.Background(), &business.BatchJob{
			ID: id, TenantID: "tenant-lock", Selector: "all",
			Config: business.BatchJobConfig{BatchSize: 1}, Targets: []string{"s-0"},
			Status: business.BatchJobStatusRunning, CreatedAt: now, UpdatedAt: now,
			Steps: pending,
		}))
		ids = append(ids, id)
	}
	return ids
}

// beginImmediateOn opens a second pool on the database file at path and takes
// its write lock with BEGIN IMMEDIATE on one connection, which it returns. The
// pool and the connection are closed when the test ends.
func beginImmediateOn(t *testing.T, path string) *sql.Conn {
	t.Helper()
	ctx := context.Background()
	locker, err := sql.Open("sqlite", "file:"+path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = locker.Close() })
	conn, err := locker.Conn(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	_, err = conn.ExecContext(ctx, "BEGIN IMMEDIATE")
	require.NoError(t, err)
	return conn
}

// TestSQLiteProvider_CreateBatchJobStore_InMemoryPinned proves the store the
// provider creates on an in-memory database is pinned to one connection, the
// only connection that sees the database its tables were created in.
func TestSQLiteProvider_CreateBatchJobStore_InMemoryPinned(t *testing.T) {
	for name, cfg := range inMemoryBatchJobStoreConfigs() {
		t.Run(name, func(t *testing.T) {
			created, err := (&SQLiteProvider{}).CreateBatchJobStore(cfg)
			require.NoError(t, err)
			t.Cleanup(func() { _ = created.Close() })
			store, ok := created.(*SQLiteBatchJobStore)
			require.True(t, ok, "CreateBatchJobStore returned %T", created)
			assert.Equal(t, 1, store.db.Stats().MaxOpenConnections)
		})
	}
}

// TestSQLiteBatchJobStore_ConcurrentStepWritesBesideMainPool walks several
// rolling batch jobs through their steps at once while the provider's main
// business-store pool writes to the same file. The writes go in rounds because
// SQLite's busy handler does not queue writers: writers in a tight loop, or a
// periodic writer in step with its retry interval, can starve one waiter past
// its lock wait.
func TestSQLiteBatchJobStore_ConcurrentStepWritesBesideMainPool(t *testing.T) {
	const (
		jobs    = 8
		steps   = 6
		readers = 2
	)
	path := filepath.Join(t.TempDir(), "batch_beside_main.db")
	bundle, err := (&SQLiteProvider{}).OpenBusinessStores(path)
	require.NoError(t, err)
	lease, ok := bundle.Lease.(*SQLiteLeaseStore)
	require.True(t, ok, "OpenBusinessStores returned lease store %T", bundle.Lease)
	t.Cleanup(func() { _ = lease.Close() })
	store := newTestBatchJobStore(t, path)
	ids := createPendingStepJobs(t, store, jobs, steps)

	rec := &storeCallRecorder{}
	mainPoolWrite := leaseRenewal(t, lease)
	writersDone := make(chan struct{})
	var readerGroup sync.WaitGroup
	for r := 0; r < readers; r++ {
		readerGroup.Add(1)
		go func() {
			defer readerGroup.Done()
			readBatchJobsUntil(store, rec, ids, steps, writersDone)
		}()
	}
	start := time.Now()
	go func() {
		defer close(writersDone)
		walkBatchJobsInRounds(store, rec, ids, steps, mainPoolWrite)
	}()
	finished := closedWithin(writersDone, time.Minute)
	wall := time.Since(start)
	if finished {
		readerGroup.Wait()
	}

	rec.report(t, wall)
	require.True(t, finished, "step writers did not finish within a minute")
	requireWalkedJobs(t, store, ids, steps)
}

// storeCallRecorder collects every failed store call and the slowest call.
type storeCallRecorder struct {
	mu          sync.Mutex
	calls       int
	errs        []error
	slowest     time.Duration
	slowestCall string
}

func (r *storeCallRecorder) call(name string, fn func() error) {
	start := time.Now()
	err := fn()
	took := time.Since(start)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	if err != nil {
		r.errs = append(r.errs, fmt.Errorf("%s: %w", name, err))
	}
	if took > r.slowest {
		r.slowest, r.slowestCall = took, name
	}
}

func (r *storeCallRecorder) report(t *testing.T, wall time.Duration) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	t.Logf("write phase wall time %s; slowest of %d store calls %s (%s)", wall, r.calls, r.slowest, r.slowestCall)
	if len(r.errs) > 0 {
		t.Errorf("%d of %d store calls failed; first:\n%v", len(r.errs), r.calls, errors.Join(r.errs[:min(len(r.errs), 5)]...))
	}
}

// leaseRenewal claims a lease through lease and returns a call that renews it
// and fails if the lease was lost.
func leaseRenewal(t *testing.T, lease business.LeaseStore) func() error {
	t.Helper()
	const name, holder = "batch-beside-main", "node-1"
	ctx := context.Background()
	first, err := lease.AcquireOrRenew(ctx, name, holder, time.Minute)
	require.NoError(t, err)
	require.True(t, first.Acquired, "first lease claim")
	return func() error {
		state, err := lease.AcquireOrRenew(ctx, name, holder, time.Minute)
		if err != nil {
			return err
		}
		if !state.Acquired || state.Token != first.Token {
			return fmt.Errorf("renewal acquired=%t token=%d, want token %d", state.Acquired, state.Token, first.Token)
		}
		return nil
	}
}

// walkBatchJobsInRounds persists, for every job at once, each step as running
// and then completed, and finally the job as completed, as the rolling batch
// executor does. Every round also runs mainPoolWrite, and ends when every write
// of the round has returned.
func walkBatchJobsInRounds(store business.BatchJobStore, rec *storeCallRecorder, ids []string, steps int, mainPoolWrite func() error) {
	ctx := context.Background()
	round := func(name string, write func(id string) error) {
		var wg sync.WaitGroup
		wg.Add(len(ids) + 1)
		go func() {
			defer wg.Done()
			rec.call("main pool write", mainPoolWrite)
		}()
		for _, id := range ids {
			go func(id string) {
				defer wg.Done()
				rec.call(name, func() error { return write(id) })
			}(id)
		}
		wg.Wait()
	}
	for k := 0; k < steps; k++ {
		round("UpdateBatchStep running", func(id string) error {
			return store.UpdateBatchStep(ctx, id, business.BatchStep{
				Index: k, StewardIDs: []string{fmt.Sprintf("s-%d", k)}, Status: business.BatchStepStatusRunning,
			})
		})
		round("UpdateBatchStep completed", func(id string) error {
			return store.UpdateBatchStep(ctx, id, walkedStep(id, k))
		})
	}
	round("TransitionBatchJobStatus", func(id string) error {
		return store.TransitionBatchJobStatus(ctx, id,
			business.BatchJobTransition{From: business.BatchJobStatusRunning, To: business.BatchJobStatusCompleted})
	})
}

func walkedStep(id string, k int) business.BatchStep {
	return business.BatchStep{
		Index: k, StewardIDs: []string{fmt.Sprintf("s-%d", k)}, Status: business.BatchStepStatusCompleted,
		FailedIDs: []string{fmt.Sprintf("%s-failed-%d", id, k)}, RollbackJobID: fmt.Sprintf("%s-rollback-%d", id, k),
	}
}

// readBatchJobsUntil reads one job and both job lists until stop closes.
func readBatchJobsUntil(store business.BatchJobStore, rec *storeCallRecorder, ids []string, steps int, stop <-chan struct{}) {
	ctx := context.Background()
	for i := 0; ; i++ {
		select {
		case <-stop:
			return
		default:
		}
		id := ids[i%len(ids)]
		rec.call("GetBatchJob", func() error {
			job, err := store.GetBatchJob(ctx, id)
			return checkReadJobs([]*business.BatchJob{job}, err, 1, steps)
		})
		rec.call("ListBatchJobsByTenant", func() error {
			jobs, err := store.ListBatchJobsByTenant(ctx, "tenant-lock")
			return checkReadJobs(jobs, err, len(ids), steps)
		})
		rec.call("ListBatchJobs", func() error {
			jobs, err := store.ListBatchJobs(ctx, "", 0, 0)
			return checkReadJobs(jobs, err, len(ids), steps)
		})
	}
}

func checkReadJobs(jobs []*business.BatchJob, err error, want, steps int) error {
	if err != nil {
		return err
	}
	if len(jobs) != want {
		return fmt.Errorf("read %d jobs, want %d", len(jobs), want)
	}
	for _, job := range jobs {
		if job == nil {
			return errors.New("read a nil job without an error")
		}
		if len(job.Steps) != steps {
			return fmt.Errorf("job %s has %d steps, want %d", job.ID, len(job.Steps), steps)
		}
	}
	return nil
}

// closedWithin reports whether done is closed within d.
func closedWithin(done <-chan struct{}, d time.Duration) bool {
	select {
	case <-done:
		return true
	case <-time.After(d):
		return false
	}
}

// requireWalkedJobs reads every job back completed with all steps completed in
// index order.
func requireWalkedJobs(t *testing.T, store business.BatchJobStore, ids []string, steps int) {
	t.Helper()
	for _, id := range ids {
		job, err := store.GetBatchJob(context.Background(), id)
		require.NoError(t, err)
		assert.Equal(t, business.BatchJobStatusCompleted, job.Status, "job %s status", id)
		require.Len(t, job.Steps, steps, "job %s steps", id)
		for k, step := range job.Steps {
			assert.Equal(t, walkedStep(id, k), step, "job %s step %d", id, k)
		}
	}
}

// previousReleaseBatchTablesDDL is the batch_jobs and batch_steps DDL the
// previous release created, before pause_reason and control_actions_json.
var previousReleaseBatchTablesDDL = []string{`
CREATE TABLE IF NOT EXISTS batch_jobs (
    id              TEXT NOT NULL PRIMARY KEY,
    tenant_id       TEXT NOT NULL,
    selector        TEXT NOT NULL,
    config_json     TEXT NOT NULL,
    targets_json    TEXT NOT NULL DEFAULT '[]',
    status          TEXT NOT NULL,
    created_at      DATETIME NOT NULL,
    updated_at      DATETIME NOT NULL,
    initiated_by    TEXT
);`, `
CREATE TABLE IF NOT EXISTS batch_steps (
    job_id           TEXT NOT NULL,
    step_index       INTEGER NOT NULL,
    status           TEXT NOT NULL,
    steward_ids_json TEXT NOT NULL DEFAULT '[]',
    started_at       DATETIME,
    completed_at     DATETIME,
    failed_ids_json  TEXT NOT NULL DEFAULT '[]',
    rollback_job_id  TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (job_id, step_index)
);`}

// TestSQLiteBatchJobStore_InitializeAddsControlColumns proves a database file
// the previous release created gains the control columns on Initialize, keeps
// its job and accepts a transition with a control action.
func TestSQLiteBatchJobStore_InitializeAddsControlColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old_batch_jobs.db")
	old, err := openDB(path)
	require.NoError(t, err)
	for _, ddl := range previousReleaseBatchTablesDDL {
		_, err = old.Exec(ddl)
		require.NoError(t, err)
	}
	_, err = old.Exec(`
INSERT INTO batch_jobs (id, tenant_id, selector, config_json, targets_json, status, created_at, updated_at, initiated_by)
VALUES ('old-job', 'tenant-old', 'tag:prod', '{"BatchSize":2,"PreviousConfigRef":"cfg-v1"}', '["s-1"]',
        'running', '2026-12-01 10:00:00', '2026-12-01 10:00:00', 'op')`)
	require.NoError(t, err)
	require.NoError(t, old.Close())

	store, err := NewBatchJobStoreSQLFromDSN(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	require.NoError(t, store.Initialize(ctx))
	require.NoError(t, store.Initialize(ctx))

	got, err := store.GetBatchJob(ctx, "old-job")
	require.NoError(t, err)
	assert.Empty(t, got.PauseReason)
	assert.NotNil(t, got.ControlActions)
	assert.Empty(t, got.ControlActions)
	listed, err := store.ListBatchJobs(ctx, "", 10, 0)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, "old-job", listed[0].ID)

	at := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	require.NoError(t, store.TransitionBatchJobStatus(ctx, "old-job", business.BatchJobTransition{
		From: business.BatchJobStatusRunning, To: business.BatchJobStatusPaused,
		PauseReason: business.BatchJobPauseReasonOperator,
		Action:      &business.BatchJobControlAction{Action: business.BatchJobActionPause, Actor: "user-1", At: at},
	}))
	got, err = store.GetBatchJob(ctx, "old-job")
	require.NoError(t, err)
	assert.Equal(t, business.BatchJobStatusPaused, got.Status)
	assert.Equal(t, business.BatchJobPauseReasonOperator, got.PauseReason)
	require.Len(t, got.ControlActions, 1)
	assert.Equal(t, "user-1", got.ControlActions[0].Actor)
	assert.True(t, at.Equal(got.ControlActions[0].At))
}
