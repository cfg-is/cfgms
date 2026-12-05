// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const batchJobProbeRole = "cfgms_batch_job_probe"

// newProbePassword returns a password for a throwaway probe role, generated per
// test run.
func newProbePassword(t *testing.T) string {
	t.Helper()
	b := make([]byte, 24)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}

// batchTestDSN returns a DSN for the test database as the test superuser, with
// extra appended as further key=value run-time parameters.
func batchTestDSN(extra string) string {
	cfg := getTestConfig()
	dsn := fmt.Sprintf("host=%s port=%d dbname=%s user=%s password=%s sslmode=%s",
		cfg["host"], cfg["port"], cfg["database"], cfg["username"], cfg["password"], cfg["sslmode"])
	if extra != "" {
		dsn += " " + extra
	}
	return dsn
}

// batchTestJob returns a job with targets and two steps; every time is
// truncated to microseconds, PostgreSQL's precision, so a read-back compares
// equal to the input.
func batchTestJob(id, tenantID string, createdAt time.Time) *business.BatchJob {
	created := createdAt.UTC().Truncate(time.Microsecond)
	started := created.Add(time.Second)
	completed := created.Add(2 * time.Second)
	return &business.BatchJob{
		ID:             id,
		TenantID:       tenantID,
		Selector:       "tag:prod",
		Config:         business.BatchJobConfig{BatchSize: 2, PreviousConfigRef: "cfg-v7"},
		Targets:        []string{"s-1", "s-2", "s-3"},
		Status:         business.BatchJobStatusRunning,
		ControlActions: []business.BatchJobControlAction{},
		Steps: []business.BatchStep{
			{
				Index: 0, StewardIDs: []string{"s-1", "s-2"}, Status: business.BatchStepStatusCompleted,
				StartedAt: &started, CompletedAt: &completed, FailedIDs: []string{}, RollbackJobID: "",
			},
			{
				Index: 1, StewardIDs: []string{"s-3"}, Status: business.BatchStepStatusPending,
				FailedIDs: []string{}, RollbackJobID: "",
			},
		},
		CreatedAt:   created,
		UpdatedAt:   created,
		InitiatedBy: "operator@example.com",
	}
}

// batchJobStoreOnProbe builds the store on the superuser pool db (which owns
// and creates the schema) and returns a store on a non-superuser,
// non-BYPASSRLS pool, as a controller connected as a service role would run.
func batchJobStoreOnProbe(t *testing.T, db *sql.DB) (*DatabaseBatchJobStore, *sql.DB) {
	t.Helper()
	_, err := NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)
	probe := provisionTableProbe(t, db, batchJobProbeRole, newProbePassword(t), tableBatchJobs, tableBatchJobSteps)
	var bypass bool
	require.NoError(t, probe.QueryRow(`SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&bypass))
	require.False(t, bypass, "the probe must be subject to row-level security")
	return &DatabaseBatchJobStore{db: probe}, probe
}

// TestBatchJobStore_Contract runs the shared BatchJobStore contract against
// PostgreSQL.
func TestBatchJobStore_Contract(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)
	business.BatchJobStoreContract(t, store)
}

// TestBatchJobStore_ContractUnderRLS runs the same contract as a non-superuser
// role. Superusers bypass row-level security even under FORCE, so only this
// proves the writes (including the step upsert) and the all-tenant listing work
// under the policies a cluster runs with.
func TestBatchJobStore_ContractUnderRLS(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	store, _ := batchJobStoreOnProbe(t, db)
	business.BatchJobStoreContract(t, store)

	// Beyond the contract: the all-tenant listing returns several tenants' jobs,
	// and an upsert replaces an existing step, through the same RLS-bound pool.
	ctx := context.Background()
	base := time.Now()
	require.NoError(t, store.CreateBatchJob(ctx, batchTestJob("rls-batch-a", "rls-batch-tenant-a", base)))
	require.NoError(t, store.CreateBatchJob(ctx, batchTestJob("rls-batch-b", "rls-batch-tenant-b", base)))
	all, err := store.ListBatchJobs(ctx, "", 0, 0)
	require.NoError(t, err)
	tenants := map[string]bool{}
	for _, j := range all {
		tenants[j.TenantID] = true
	}
	assert.True(t, tenants["rls-batch-tenant-a"] && tenants["rls-batch-tenant-b"],
		"an empty tenant must list jobs of every tenant under RLS")

	step := business.BatchStep{Index: 1, StewardIDs: []string{"s-3"}, Status: business.BatchStepStatusFailed,
		FailedIDs: []string{"s-3"}, RollbackJobID: "rb-1"}
	require.NoError(t, store.UpdateBatchStep(ctx, "rls-batch-b", step))
	got, err := store.GetBatchJob(ctx, "rls-batch-b")
	require.NoError(t, err)
	require.Len(t, got.Steps, 2)
	assert.Equal(t, step, got.Steps[1], "the conflicting step must be replaced under RLS")
}

// TestBatchJobStore_TwoHandlesShareJobs proves the cluster property the store
// exists for: two stores on two connection pools to one database see each
// other's jobs, status updates and steps.
func TestBatchJobStore_TwoHandlesShareJobs(t *testing.T) {
	dbA := setupTestDatabase(t)
	t.Cleanup(func() { _ = dbA.Close() })
	dbB := getTestDB(t)
	t.Cleanup(func() { _ = dbB.Close() })
	ctx := context.Background()

	nodeA, err := NewDatabaseBatchJobStore(dbA, getTestConfig())
	require.NoError(t, err)
	nodeB, err := NewDatabaseBatchJobStore(dbB, getTestConfig())
	require.NoError(t, err)

	want := batchTestJob("batch-shared", "tenant-shared", time.Now())
	require.NoError(t, nodeA.CreateBatchJob(ctx, want))

	got, err := nodeB.GetBatchJob(ctx, "batch-shared")
	require.NoError(t, err, "a job created through one handle must be readable through another")
	assert.Equal(t, want, got)

	for _, tenant := range []string{"", "tenant-shared"} {
		list, err := nodeB.ListBatchJobs(ctx, tenant, 0, 0)
		require.NoError(t, err)
		require.Len(t, list, 1, "tenant %q", tenant)
		assert.Equal(t, want, list[0], "tenant %q", tenant)
	}

	require.NoError(t, nodeB.TransitionBatchJobStatus(ctx, "batch-shared", business.BatchJobTransition{
		From: business.BatchJobStatusRunning, To: business.BatchJobStatusPaused,
		PauseReason: business.BatchJobPauseReasonOperator,
		Action:      &business.BatchJobControlAction{Action: business.BatchJobActionPause, Actor: "user-1", At: time.Now().UTC()},
	}))
	failed := business.BatchStep{Index: 1, StewardIDs: []string{"s-3"}, Status: business.BatchStepStatusFailed,
		FailedIDs: []string{"s-3"}, RollbackJobID: "rb-shared"}
	require.NoError(t, nodeB.UpdateBatchStep(ctx, "batch-shared", failed))

	got, err = nodeA.GetBatchJob(ctx, "batch-shared")
	require.NoError(t, err)
	assert.Equal(t, business.BatchJobStatusPaused, got.Status, "a status update through one handle must be visible through another")
	require.Len(t, got.Steps, 2)
	assert.Equal(t, want.Steps[0], got.Steps[0])
	assert.Equal(t, failed, got.Steps[1], "a step upsert through one handle must be visible through another")
	assert.True(t, got.UpdatedAt.After(want.UpdatedAt), "updates must advance updated_at")
}

// TestBatchJobStore_PersistsAcrossReopen writes a job, drops the store and opens
// a new one on the same database (a controller restart), then reads it back.
func TestBatchJobStore_PersistsAcrossReopen(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()

	first, err := NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)
	job := batchTestJob("batch-reopen", "tenant-reopen", time.Now())
	require.NoError(t, first.CreateBatchJob(ctx, job))
	require.NoError(t, first.UpdateBatchTargets(ctx, "batch-reopen", []string{"s-9"}))
	require.NoError(t, first.Close())

	second, err := NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)
	got, err := second.GetBatchJob(ctx, "batch-reopen")
	require.NoError(t, err)
	assert.Equal(t, []string{"s-9"}, got.Targets)
	assert.Equal(t, job.Steps, got.Steps)
	assert.Equal(t, job.Config, got.Config)

	byTenant, err := second.ListBatchJobsByTenant(ctx, "tenant-reopen")
	require.NoError(t, err)
	require.Len(t, byTenant, 1)
	assert.Equal(t, "batch-reopen", byTenant[0].ID)
}

// TestBatchJobStore_TenantIsolationUnderRLS proves, on the non-superuser probe
// pool with tenant A's context set, that tenant B's job and step rows can be
// neither seen, changed, deleted nor forged.
func TestBatchJobStore_TenantIsolationUnderRLS(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	store, probe := batchJobStoreOnProbe(t, db)
	for _, table := range []string{tableBatchJobs, tableBatchJobSteps} {
		_, err := db.ExecContext(ctx, fmt.Sprintf(`GRANT DELETE ON %s TO %s`,
			pq.QuoteIdentifier(table), pq.QuoteIdentifier(batchJobProbeRole)))
		require.NoError(t, err)
	}

	const tenantA, tenantB = "iso-batch-tenant-a", "iso-batch-tenant-b"
	require.NoError(t, store.CreateBatchJob(ctx, batchTestJob("iso-a", tenantA, time.Now())))
	require.NoError(t, store.CreateBatchJob(ctx, batchTestJob("iso-b", tenantB, time.Now())))

	inTenantA := func(fn func(tx *sql.Tx)) {
		tx, err := probe.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		_, err = tx.ExecContext(ctx, `SELECT set_config('app.current_tenant', $1, true)`, tenantA)
		require.NoError(t, err)
		fn(tx)
	}
	affected := func(tx *sql.Tx, query string, args ...interface{}) int64 {
		res, err := tx.ExecContext(ctx, query, args...)
		require.NoError(t, err, query)
		n, err := res.RowsAffected()
		require.NoError(t, err)
		return n
	}

	cases := []struct {
		table, idColumn, update, insert string
	}{
		{
			table: tableBatchJobs, idColumn: "id",
			update: `UPDATE cfgms_batch_jobs SET status = 'failed' WHERE id = $1`,
			insert: `INSERT INTO cfgms_batch_jobs (id, tenant_id, selector, config, status, created_at, updated_at)
				VALUES ('iso-forged', $1, 's', '{}'::jsonb, 'pending', now(), now())`,
		},
		{
			table: tableBatchJobSteps, idColumn: "job_id",
			update: `UPDATE cfgms_batch_job_steps SET status = 'failed' WHERE job_id = $1`,
			insert: `INSERT INTO cfgms_batch_job_steps (job_id, tenant_id, step_index, status)
				VALUES ('iso-b', $1, 7, 'pending')`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.table, func(t *testing.T) {
			ident := pq.QuoteIdentifier(tc.table)
			inTenantA(func(tx *sql.Tx) {
				var foreign, own int
				require.NoError(t, tx.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE tenant_id <> $1),
					count(*) FILTER (WHERE tenant_id = $1) FROM `+ident, tenantA).Scan(&foreign, &own))
				assert.Zero(t, foreign, "SELECT must see only tenant A rows")
				assert.Positive(t, own, "tenant A must see its own rows")
				assert.Zero(t, affected(tx, tc.update, "iso-b"), "UPDATE of a tenant B row must affect nothing")
				assert.Zero(t, affected(tx, `DELETE FROM `+ident+` WHERE `+pq.QuoteIdentifier(tc.idColumn)+` = $1`, "iso-b"),
					"DELETE of a tenant B row must affect nothing")
			})
			inTenantA(func(tx *sql.Tx) {
				_, err := tx.ExecContext(ctx, tc.insert, tenantB)
				require.Error(t, err, "INSERT of a tenant B row must be refused")
				assert.Contains(t, err.Error(), "row-level security")
			})
		})
	}

	got, err := store.GetBatchJob(ctx, "iso-b")
	require.NoError(t, err)
	assert.Equal(t, business.BatchJobStatusRunning, got.Status)
	assert.Len(t, got.Steps, 2, "tenant B's steps must be untouched")
}

// TestBatchJobStore_ListOrderAndPaging covers the total order of the listings,
// paging, the no-limit form and the attachment of steps to the right jobs.
func TestBatchJobStore_ListOrderAndPaging(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	store, err := NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)

	same := time.Now()
	later := same.Add(time.Minute)
	ids := []string{"page-b", "page-d", "page-a", "page-c"} // equal created_at; inserted out of order
	for _, id := range ids {
		require.NoError(t, store.CreateBatchJob(ctx, batchTestJob(id, "tenant-page", same)))
	}
	noSteps := batchTestJob("page-z", "tenant-page", later)
	noSteps.Steps = nil
	noSteps.Targets = nil
	require.NoError(t, store.CreateBatchJob(ctx, noSteps))
	oneStep := batchTestJob("page-other", "tenant-other", later)
	oneStep.Steps = oneStep.Steps[:1]
	require.NoError(t, store.CreateBatchJob(ctx, oneStep))

	wantDesc := []string{"page-z", "page-d", "page-c", "page-b", "page-a"}
	all, err := store.ListBatchJobs(ctx, "tenant-page", 0, 0)
	require.NoError(t, err)
	assert.Equal(t, wantDesc, batchJobIDs(all), "created_at DESC, id DESC")

	var paged []string
	for offset := 0; offset < 10; offset += 2 {
		page, err := store.ListBatchJobs(ctx, "tenant-page", 2, offset)
		require.NoError(t, err)
		require.NotNil(t, page)
		paged = append(paged, batchJobIDs(page)...)
	}
	assert.Equal(t, wantDesc, paged, "paging must return every job exactly once")

	neg, err := store.ListBatchJobs(ctx, "tenant-page", -1, -5)
	require.NoError(t, err)
	assert.Equal(t, wantDesc, batchJobIDs(neg), "limit <= 0 is no limit and a negative offset is 0")

	asc, err := store.ListBatchJobsByTenant(ctx, "tenant-page")
	require.NoError(t, err)
	assert.Equal(t, []string{"page-a", "page-b", "page-c", "page-d", "page-z"}, batchJobIDs(asc), "created_at ASC, id ASC")

	everyone, err := store.ListBatchJobs(ctx, "", 0, 0)
	require.NoError(t, err)
	steps := map[string]int{}
	for _, j := range everyone {
		require.NotNil(t, j.Steps, "%s: Steps must never be nil", j.ID)
		require.NotNil(t, j.Targets, "%s: Targets must never be nil", j.ID)
		for _, st := range j.Steps {
			require.NotNil(t, st.StewardIDs)
			require.NotNil(t, st.FailedIDs)
		}
		steps[j.ID] = len(j.Steps)
	}
	assert.Equal(t, map[string]int{"page-a": 2, "page-b": 2, "page-c": 2, "page-d": 2, "page-z": 0, "page-other": 1}, steps)

	none, err := store.ListBatchJobs(ctx, "tenant-none", 10, 0)
	require.NoError(t, err)
	assert.NotNil(t, none)
	assert.Empty(t, none)
	noneByTenant, err := store.ListBatchJobsByTenant(ctx, "tenant-none")
	require.NoError(t, err)
	assert.NotNil(t, noneByTenant)
	assert.Empty(t, noneByTenant)
}

func batchJobIDs(jobs []*business.BatchJob) []string {
	out := make([]string, 0, len(jobs))
	for _, j := range jobs {
		out = append(out, j.ID)
	}
	return out
}

// TestBatchJobStore_CreateErrors covers the nil job and the duplicate ID; the
// duplicate carries a different step set, and the first job's steps surviving
// the refused create proves the job and its steps are written in one
// transaction.
func TestBatchJobStore_CreateErrors(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	store, err := NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)

	require.Error(t, store.CreateBatchJob(ctx, nil))

	first := batchTestJob("batch-dup", "tenant-dup", time.Now())
	require.NoError(t, store.CreateBatchJob(ctx, first))

	dup := batchTestJob("batch-dup", "tenant-dup", time.Now())
	dup.Status = business.BatchJobStatusPending
	dup.Steps = []business.BatchStep{
		{Index: 0, StewardIDs: []string{"x-1"}, Status: business.BatchStepStatusFailed, FailedIDs: []string{"x-1"}},
		{Index: 5, StewardIDs: []string{"x-5"}, Status: business.BatchStepStatusPending, FailedIDs: []string{}},
	}
	err = store.CreateBatchJob(ctx, dup)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "already exists")

	got, err := store.GetBatchJob(ctx, "batch-dup")
	require.NoError(t, err)
	assert.Equal(t, first, got, "a refused create must leave the first job and its steps intact")
}

// TestBatchJobStore_UpdateNotFound covers the three update methods on an
// unknown job.
func TestBatchJobStore_UpdateNotFound(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	store, err := NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)

	assert.ErrorIs(t, store.TransitionBatchJobStatus(ctx, "ghost",
		business.BatchJobTransition{From: business.BatchJobStatusRunning, To: business.BatchJobStatusFailed}), business.ErrBatchJobNotFound)
	assert.ErrorIs(t, store.UpdateBatchTargets(ctx, "ghost", nil), business.ErrBatchJobNotFound)
	assert.ErrorIs(t, store.UpdateBatchStep(ctx, "ghost", business.BatchStep{}), business.ErrBatchJobNotFound)
	_, err = store.GetBatchJob(ctx, "ghost")
	assert.ErrorIs(t, err, business.ErrBatchJobNotFound)

	var steps int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM cfgms_batch_job_steps WHERE job_id = 'ghost'`).Scan(&steps))
	assert.Zero(t, steps, "a step for an unknown job must not be written")
}

// TestBatchJobStore_SchemaIdempotent proves the table creation can run on every
// startup of every node without losing data.
func TestBatchJobStore_SchemaIdempotent(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	schemas := NewDatabaseSchemas()
	require.NoError(t, schemas.CreateBatchJobTables(ctx, db))

	store := &DatabaseBatchJobStore{db: db}
	job := batchTestJob("batch-idem", "tenant-idem", time.Now())
	require.NoError(t, store.CreateBatchJob(ctx, job))

	require.NoError(t, schemas.CreateBatchJobTables(ctx, db))
	_, err := NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)

	got, err := store.GetBatchJob(ctx, "batch-idem")
	require.NoError(t, err)
	assert.Equal(t, job, got)
}

// TestBatchJobTables_UseCfgmsPrefix proves both tables are created under the
// cfgms_ prefix the provider's shared tables use.
func TestBatchJobTables_UseCfgmsPrefix(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	require.NoError(t, NewDatabaseSchemas().CreateBatchJobTables(ctx, db))
	for _, table := range []string{"cfgms_batch_jobs", "cfgms_batch_job_steps"} {
		var reg sql.NullString
		require.NoError(t, db.QueryRowContext(ctx, `SELECT to_regclass($1)::text`, table).Scan(&reg))
		assert.True(t, reg.Valid, "%s must exist", table)
	}
}

// TestBatchJobTables_ListingIndexesExistAndAreValid proves the two listing
// indexes (the unique constraints of cfgms_batch_jobs) exist with their column
// order, are valid and ready after the store is constructed and after a second
// construction, and that the planner answers the per-tenant listing from one of
// them, read backward, without sorting.
func TestBatchJobTables_ListingIndexesExistAndAreValid(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()

	want := map[string]string{
		"cfgms_batch_jobs_tenant_created_key": "(tenant_id, created_at, id)",
		"cfgms_batch_jobs_created_key":        "(created_at, id)",
	}
	assertIndexes := func(stage string) {
		for index, columns := range want {
			var valid, ready, unique bool
			var def string
			err := db.QueryRowContext(ctx, `
				SELECT i.indisvalid, i.indisready, i.indisunique, pg_get_indexdef(i.indexrelid)
				FROM pg_index i
				WHERE i.indexrelid = to_regclass($1) AND i.indrelid = to_regclass('cfgms_batch_jobs')`,
				index).Scan(&valid, &ready, &unique, &def)
			require.NoError(t, err, "%s: index %s must exist on cfgms_batch_jobs", stage, index)
			assert.True(t, valid, "%s: index %s must be valid", stage, index)
			assert.True(t, ready, "%s: index %s must be ready", stage, index)
			assert.True(t, unique, "%s: index %s must back the unique constraint", stage, index)
			assert.True(t, strings.HasSuffix(def, "USING btree "+columns), "%s: %s is %q, want columns %s", stage, index, def, columns)
		}
	}

	_, err := NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)
	assertIndexes("after the first construction")
	_, err = NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)
	assertIndexes("after a second construction")

	tx, err := db.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	for _, stmt := range []string{"SET LOCAL enable_seqscan = off", "SET LOCAL enable_bitmapscan = off", "SET LOCAL enable_sort = off"} {
		_, err := tx.ExecContext(ctx, stmt)
		require.NoError(t, err)
	}
	rows, err := tx.QueryContext(ctx, `EXPLAIN SELECT `+batchJobColumns+` FROM cfgms_batch_jobs
		WHERE tenant_id = 'explain-tenant' ORDER BY created_at DESC, id DESC LIMIT 10 OFFSET 0`)
	require.NoError(t, err)
	var plan []string
	for rows.Next() {
		var line string
		require.NoError(t, rows.Scan(&line))
		plan = append(plan, line)
	}
	require.NoError(t, rows.Err())
	require.NoError(t, rows.Close())
	text := strings.Join(plan, "\n")
	assert.Contains(t, text, "Index Scan Backward using cfgms_batch_jobs_tenant_created_key", "plan:\n%s", text)
	assert.NotContains(t, text, "Sort", "plan:\n%s", text)
}

// TestBatchJobStore_ConcurrentConstructionOnFreshSchema starts several nodes at
// once on a database without the batch job tables, each with its own pool, as a
// cluster does on its first start: every construction must finish.
func TestBatchJobStore_ConcurrentConstructionOnFreshSchema(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	const nodes = 4
	const appName = "cfgms_batch_concurrent_construction"

	pools := make([]*sql.DB, nodes)
	for i := range pools {
		pool, err := sql.Open("postgres", batchTestDSN("application_name="+appName))
		require.NoError(t, err)
		pools[i] = pool
	}
	done := make(chan error, nodes)
	for _, pool := range pools {
		go func(pool *sql.DB) {
			_, err := NewDatabaseBatchJobStore(pool, getTestConfig())
			done <- err
		}(pool)
	}

	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	for finished := 0; finished < nodes; finished++ {
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-timer.C:
			// End the stuck sessions so closing the pools (which waits for running
			// queries) cannot hang the suite.
			_, _ = db.Exec(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1`, appName)
			for _, pool := range pools {
				_ = pool.Close()
			}
			t.Fatalf("only %d of %d concurrent NewDatabaseBatchJobStore calls finished within 30s: start-up deadlocked", finished, nodes)
		}
	}
	for _, pool := range pools {
		require.NoError(t, pool.Close())
	}
}

// TestBatchJobStore_CreateRejectsDuplicateStepIndex proves a job whose steps
// repeat an index is refused as a whole: no job row and no step row remain.
func TestBatchJobStore_CreateRejectsDuplicateStepIndex(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	store, err := NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)

	job := batchTestJob("batch-dup-step", "tenant-dup-step", time.Now())
	job.Steps[1].Index = 0
	require.Error(t, store.CreateBatchJob(ctx, job))

	_, err = store.GetBatchJob(ctx, "batch-dup-step")
	assert.ErrorIs(t, err, business.ErrBatchJobNotFound)
	var steps int
	require.NoError(t, db.QueryRowContext(ctx, `SELECT count(*) FROM cfgms_batch_job_steps WHERE job_id = 'batch-dup-step'`).Scan(&steps))
	assert.Zero(t, steps)
}

// TestBatchJobStore_StepsReturnInIndexOrder writes steps so that their physical
// order differs from their index order (created out of order, rewritten after a
// later step exists) and requires every read to return them by index.
func TestBatchJobStore_StepsReturnInIndexOrder(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	store, err := NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)

	reversed := batchTestJob("order-reversed", "tenant-order", time.Now())
	reversed.Steps[0], reversed.Steps[1] = reversed.Steps[1], reversed.Steps[0] // index 1, then 0
	require.NoError(t, store.CreateBatchJob(ctx, reversed))

	rewritten := batchTestJob("order-rewritten", "tenant-order", time.Now())
	require.NoError(t, store.CreateBatchJob(ctx, rewritten))
	require.NoError(t, store.UpdateBatchStep(ctx, "order-rewritten",
		business.BatchStep{Index: 2, StewardIDs: []string{"s-4"}, Status: business.BatchStepStatusPending}))
	require.NoError(t, store.UpdateBatchStep(ctx, "order-rewritten",
		business.BatchStep{Index: 0, StewardIDs: []string{"s-1"}, Status: business.BatchStepStatusFailed, FailedIDs: []string{"s-1"}}))

	want := map[string][]int{"order-reversed": {0, 1}, "order-rewritten": {0, 1, 2}}
	check := func(source string, job *business.BatchJob) {
		var got []int
		for _, st := range job.Steps {
			got = append(got, st.Index)
		}
		assert.Equal(t, want[job.ID], got, "%s: steps of %s must be in index order", source, job.ID)
	}
	for id := range want {
		job, err := store.GetBatchJob(ctx, id)
		require.NoError(t, err)
		check("GetBatchJob", job)
	}
	list, err := store.ListBatchJobs(ctx, "", 0, 0)
	require.NoError(t, err)
	require.Len(t, list, 2)
	for _, job := range list {
		check("ListBatchJobs", job)
	}
	byTenant, err := store.ListBatchJobsByTenant(ctx, "tenant-order")
	require.NoError(t, err)
	require.Len(t, byTenant, 2)
	for _, job := range byTenant {
		check("ListBatchJobsByTenant", job)
	}
}

// TestBatchJobStore_StepOfAnotherTenantIsNotAttached plants, as the superuser, a
// step row that names a tenant B job but carries tenant A; no read attaches it
// to the job.
func TestBatchJobStore_StepOfAnotherTenantIsNotAttached(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	store, err := NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)

	require.NoError(t, store.CreateBatchJob(ctx, batchTestJob("job-of-b", "tenant-B", time.Now())))
	_, err = db.ExecContext(ctx, `INSERT INTO cfgms_batch_job_steps (job_id, tenant_id, step_index, status)
		VALUES ('job-of-b', 'tenant-A', 9, 'pending')`)
	require.NoError(t, err)

	check := func(source string, job *business.BatchJob) {
		require.Len(t, job.Steps, 2, "%s", source)
		for _, st := range job.Steps {
			assert.NotEqual(t, 9, st.Index, "%s: a step row of another tenant must not be attached", source)
		}
	}
	got, err := store.GetBatchJob(ctx, "job-of-b")
	require.NoError(t, err)
	check("GetBatchJob", got)
	list, err := store.ListBatchJobs(ctx, "", 0, 0)
	require.NoError(t, err)
	require.Len(t, list, 1)
	check("ListBatchJobs", list[0])
	byTenant, err := store.ListBatchJobsByTenant(ctx, "tenant-B")
	require.NoError(t, err)
	require.Len(t, byTenant, 1)
	check("ListBatchJobsByTenant", byTenant[0])
}

// TestBatchJobStore_TimesReturnedInUTC reads a job through a pool whose session
// time zone is not UTC: every time comes back in UTC and equal to what was
// stored.
func TestBatchJobStore_TimesReturnedInUTC(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	writer, err := NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)

	pool, err := sql.Open("postgres", batchTestDSN("timezone=America/New_York"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = pool.Close() })
	var zone string
	require.NoError(t, pool.QueryRowContext(ctx, `SHOW timezone`).Scan(&zone))
	require.Equal(t, "America/New_York", zone, "the reading pool must run in a non-UTC session time zone")
	reader := &DatabaseBatchJobStore{db: pool}

	job := batchTestJob("batch-utc", "tenant-utc", time.Now())
	require.NoError(t, writer.CreateBatchJob(ctx, job))

	got, err := reader.GetBatchJob(ctx, "batch-utc")
	require.NoError(t, err)
	assertUTC := func(name string, want, have time.Time) {
		assert.Equal(t, time.UTC, have.Location(), "%s must be in UTC", name)
		assert.True(t, want.Equal(have), "%s: got %v, want %v", name, have, want)
	}
	assertUTC("CreatedAt", job.CreatedAt, got.CreatedAt)
	assertUTC("UpdatedAt", job.UpdatedAt, got.UpdatedAt)
	require.NotNil(t, got.Steps[0].StartedAt)
	require.NotNil(t, got.Steps[0].CompletedAt)
	assertUTC("StartedAt", *job.Steps[0].StartedAt, *got.Steps[0].StartedAt)
	assertUTC("CompletedAt", *job.Steps[0].CompletedAt, *got.Steps[0].CompletedAt)
}

// TestDatabaseProvider_CreateBatchJobStore proves the provider creator returns a
// working store on the shared pool.
func TestDatabaseProvider_CreateBatchJobStore(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	provider := &DatabaseProvider{}
	t.Cleanup(func() { _ = provider.Close() })

	store, err := provider.CreateBatchJobStore(getTestConfig())
	require.NoError(t, err)
	require.NotNil(t, store)
	ctx := context.Background()
	job := batchTestJob("batch-provider", "tenant-p", time.Now())
	require.NoError(t, store.CreateBatchJob(ctx, job))
	got, err := store.GetBatchJob(ctx, "batch-provider")
	require.NoError(t, err)
	assert.Equal(t, job, got)
}

// TestDatabaseProvider_CreateBatchJobStore_BadConfig proves a configuration the
// provider cannot connect with is reported, not turned into a nil store.
func TestDatabaseProvider_CreateBatchJobStore_BadConfig(t *testing.T) {
	provider := &DatabaseProvider{}
	t.Cleanup(func() { _ = provider.Close() })

	store, err := provider.CreateBatchJobStore(map[string]interface{}{})
	require.Error(t, err)
	assert.Nil(t, store)
}

// TestDatabaseBatchJobStore_AddsControlColumnsToExistingTable proves a
// cfgms_batch_jobs table created by the previous release, without pause_reason
// and control_actions, gains both columns when the store starts, keeps its rows
// and accepts a transition with a control action.
func TestDatabaseBatchJobStore_AddsControlColumnsToExistingTable(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	ctx := context.Background()
	_, err := NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)
	for _, col := range []string{"pause_reason", "control_actions"} {
		_, err := db.ExecContext(ctx, `ALTER TABLE cfgms_batch_jobs DROP COLUMN `+col)
		require.NoError(t, err)
	}
	_, err = db.ExecContext(ctx, `
		INSERT INTO cfgms_batch_jobs (id, tenant_id, selector, config, targets, status, created_at, updated_at, initiated_by)
		VALUES ('old-job', 'tenant-old', 'tag:prod', '{"BatchSize":2,"PreviousConfigRef":"cfg-v1"}', '["s-1"]',
			'running', now(), now(), 'op')`)
	require.NoError(t, err)

	store, err := NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)
	_, err = NewDatabaseBatchJobStore(db, getTestConfig())
	require.NoError(t, err)

	got, err := store.GetBatchJob(ctx, "old-job")
	require.NoError(t, err)
	assert.Empty(t, got.PauseReason)
	assert.NotNil(t, got.ControlActions)
	assert.Empty(t, got.ControlActions)
	listed, err := store.ListBatchJobs(ctx, "", 0, 0)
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
