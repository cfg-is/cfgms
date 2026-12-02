// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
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
		ID:       "reopen-job-1",
		TenantID: "tenant-reopen",
		Selector: "tag:prod",
		Config:   business.BatchJobConfig{BatchSize: 2, PreviousConfigRef: "cfg-v7"},
		Targets:  []string{"s-1", "s-2", "s-3"},
		Status:   business.BatchJobStatusRunning,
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
