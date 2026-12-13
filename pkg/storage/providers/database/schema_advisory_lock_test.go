// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Advisory lock keys used only by these tests, distinct from every store's key.
const (
	onlineTestConcurrentLockID = 71934901
	onlineTestConcurrentOnline = 71934902
	onlineTestStallLockID      = 71934903
	onlineTestStallOnline      = 71934904
	onlineTestSameLockID       = 71934905
	onlineTestSkipLockID       = 71934906
	onlineTestSkipOnline       = 71934907
	createPhaseRefuseLockID    = 71934908
	createPhaseRefuseOnline    = 71934909
	createPhaseTextLockID      = 71934910
)

const (
	onlineScratchTable = "cfgms_online_phase_scratch"
	onlineScratchIndex = "cfgms_online_phase_scratch_a_idx"
)

// onlineScratchCreate is a create phase that makes the scratch table.
func onlineScratchCreate(ctx context.Context, e schemaExecutor) error {
	_, err := e.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+onlineScratchTable+` (id INT PRIMARY KEY, a INT)`)
	return err
}

// onlineScratchIndexSQL is the online form of the scratch table's index.
const onlineScratchIndexSQL = `CREATE INDEX CONCURRENTLY IF NOT EXISTS ` + onlineScratchIndex + ` ON ` + onlineScratchTable + ` (a)`

// freshOnlineScratch removes the scratch table (and with it any index on it,
// valid or not) now and when the test ends, so each test starts on a database
// without it.
func freshOnlineScratch(t *testing.T, db *sql.DB) {
	t.Helper()
	drop := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := db.ExecContext(ctx, `DROP INDEX IF EXISTS `+onlineScratchIndex); err != nil {
			return err
		}
		_, err := db.ExecContext(ctx, `DROP TABLE IF EXISTS `+onlineScratchTable)
		return err
	}
	require.NoError(t, drop())
	t.Cleanup(func() { assert.NoError(t, drop()) })
}

// openOnlinePools opens n pools, each standing for one controller node, whose
// sessions carry appName. When the test ends, every session still carrying
// appName is terminated before the pools close, so a stuck statement cannot
// hang the suite (closing a pool waits for its running queries).
func openOnlinePools(t *testing.T, db *sql.DB, n int, appName string) []*sql.DB {
	t.Helper()
	pools := make([]*sql.DB, n)
	for i := range pools {
		pool, err := sql.Open("postgres", batchTestDSN("application_name="+appName))
		require.NoError(t, err)
		pools[i] = pool
	}
	t.Cleanup(func() {
		terminateOnlineSessions(db, appName)
		for _, pool := range pools {
			_ = pool.Close()
		}
	})
	return pools
}

func terminateOnlineSessions(db *sql.DB, appName string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, _ = db.ExecContext(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1`, appName)
}

// waitForAdvisoryLockWaiter polls until a session carrying appName is waiting
// (not granted) on the advisory lock lockID, or until limit passes. A bigint key
// below 2^32 is stored with classid 0 and objid equal to the key.
func waitForAdvisoryLockWaiter(ctx context.Context, db *sql.DB, appName string, lockID int64, limit time.Duration) error {
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		var waiting int
		err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_locks l
			JOIN pg_stat_activity a ON a.pid = l.pid
			WHERE l.locktype = 'advisory' AND NOT l.granted
			  AND l.classid = 0 AND l.objid = $1 AND a.application_name = $2`, lockID, appName).Scan(&waiting)
		if err != nil {
			return err
		}
		if waiting > 0 {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	return fmt.Errorf("no session of %s waited on advisory lock %d within %s", appName, lockID, limit)
}

// TestCreateSchemaThenOnline_ConcurrentStartOnFreshSchema starts four nodes at
// once on a database without the scratch table. Each creates the table in the
// create phase and builds its index with CREATE INDEX CONCURRENTLY in the online
// phase. All four must finish within 30 seconds and the index must end up valid.
func TestCreateSchemaThenOnline_ConcurrentStartOnFreshSchema(t *testing.T) {
	db := getTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	freshOnlineScratch(t, db)
	const nodes = 4
	const appName = "cfgms_online_phase_concurrent_start"
	pools := openOnlinePools(t, db, nodes, appName)

	online := func(ctx context.Context, e schemaExecutor) error {
		_, err := e.ExecContext(ctx, onlineScratchIndexSQL)
		return err
	}
	start := make(chan struct{})
	done := make(chan error, nodes)
	for _, pool := range pools {
		go func(pool *sql.DB) {
			<-start
			done <- createSchemaUnderAdvisoryLockThenOnline(context.Background(), pool,
				onlineTestConcurrentLockID, onlineTestConcurrentOnline, "online scratch", onlineScratchCreate, online)
		}(pool)
	}
	close(start)

	timer := time.NewTimer(30 * time.Second)
	defer timer.Stop()
	for finished := 0; finished < nodes; finished++ {
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-timer.C:
			terminateOnlineSessions(db, appName)
			t.Fatalf("only %d of %d concurrent calls finished within 30s: start-up stalled", finished, nodes)
		}
	}

	// Every call has returned, so the node that held the online lock has finished
	// its build and released the lock.
	exists, valid := indexValidity(t, db, onlineScratchIndex)
	require.True(t, exists, "the online phase must have created the index")
	require.True(t, valid, "the index built by the online phase must be valid")
}

// TestCreateSchemaThenOnline_ConcurrentBuildInsideLockStalls proves that the
// time limit of the test above catches the hazard it guards against: a
// CREATE INDEX CONCURRENTLY issued while the create lock is held, with a second
// node waiting on that lock, does not return. The build is given 5 seconds and
// must end with a cancellation, not succeed.
func TestCreateSchemaThenOnline_ConcurrentBuildInsideLockStalls(t *testing.T) {
	db := getTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	freshOnlineScratch(t, db)
	const appName = "cfgms_online_phase_stall"
	pools := openOnlinePools(t, db, 2, appName)

	secondDone := make(chan error, 1)
	var buildErr, buildCtxErr error
	create := func(ctx context.Context, e schemaExecutor) error {
		if err := onlineScratchCreate(ctx, e); err != nil {
			return err
		}
		go func() {
			secondDone <- createSchemaUnderAdvisoryLockThenOnline(context.Background(), pools[1],
				onlineTestStallLockID, onlineTestStallOnline, "online scratch second", onlineScratchCreate, nil)
		}()
		if err := waitForAdvisoryLockWaiter(ctx, db, appName, onlineTestStallLockID, 10*time.Second); err != nil {
			return err
		}
		buildCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		// The build goes to the pool, not through e, which refuses it: another
		// session of this node, issued while this node holds the create lock and
		// the second node waits on it.
		_, buildErr = pools[0].ExecContext(buildCtx, onlineScratchIndexSQL)
		buildCtxErr = buildCtx.Err()
		return nil
	}
	require.NoError(t, createSchemaUnderAdvisoryLockThenOnline(context.Background(), pools[0],
		onlineTestStallLockID, onlineTestStallOnline, "online scratch first", create, nil))

	require.Error(t, buildErr, "a concurrent build under a lock another node waits on must not finish")
	require.ErrorIs(t, buildCtxErr, context.DeadlineExceeded, "the build must have run into its 5s limit")
	assert.True(t, isCancellation(buildErr), "the build must end with a cancellation, got: %v", buildErr)

	select {
	case err := <-secondDone:
		require.NoError(t, err, "the waiting node must finish once the lock is released")
	case <-time.After(10 * time.Second):
		t.Fatal("the waiting node did not finish within 10s of the lock being released")
	}
}

// isCancellation reports whether err is a context error or PostgreSQL's
// query_canceled (57014), which lib/pq returns when it cancels a statement
// whose context ended.
func isCancellation(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && pqErr.Code == "57014"
}

// TestCreateSchemaThenOnline_RefusesSameLockID requires a distinct online lock:
// with the create lock as the online lock, a node blocked on the create lock
// would wait on a lock held during the build. No database is needed, as the
// call is refused before the online phase could start.
func TestCreateSchemaThenOnline_RefusesSameLockID(t *testing.T) {
	db, err := sql.Open("postgres", batchTestDSN("application_name=cfgms_online_phase_same_lock"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	var createCalled, onlineCalled atomic.Bool
	online := func(context.Context, schemaExecutor) error {
		onlineCalled.Store(true)
		return nil
	}
	create := func(context.Context, schemaExecutor) error {
		createCalled.Store(true)
		return nil
	}
	err = createSchemaUnderAdvisoryLockThenOnline(context.Background(), db,
		onlineTestSameLockID, onlineTestSameLockID, "online scratch", create, online)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "online scratch")
	assert.False(t, onlineCalled.Load(), "online must not run with the create lock as its lock")
	assert.False(t, createCalled.Load(), "a misconfigured call is refused before it does any schema work")
}

// TestCreateSchemaThenOnline_SkipsWhenOnlineLockHeld: while another session holds
// the online lock (another node building now), a call runs its create phase,
// skips the online phase and returns nil without waiting.
func TestCreateSchemaThenOnline_SkipsWhenOnlineLockHeld(t *testing.T) {
	db := getTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	freshOnlineScratch(t, db)
	const appName = "cfgms_online_phase_skip"
	pools := openOnlinePools(t, db, 1, appName)

	ctx := context.Background()
	holder, err := db.Conn(ctx)
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Close() })
	_, err = holder.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, onlineTestSkipOnline)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = holder.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, onlineTestSkipOnline)
	})

	var createRan, onlineCalled atomic.Bool
	create := func(ctx context.Context, e schemaExecutor) error {
		createRan.Store(true)
		return onlineScratchCreate(ctx, e)
	}
	online := func(context.Context, schemaExecutor) error {
		onlineCalled.Store(true)
		return nil
	}
	done := make(chan error, 1)
	go func() {
		done <- createSchemaUnderAdvisoryLockThenOnline(ctx, pools[0],
			onlineTestSkipLockID, onlineTestSkipOnline, "online scratch", create, online)
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		terminateOnlineSessions(db, appName)
		t.Fatal("the call did not return within 5s while the online lock was held")
	}
	assert.True(t, createRan.Load(), "the create phase must run")
	assert.False(t, onlineCalled.Load(), "the online phase must be skipped while another session holds its lock")
	var tableExists bool
	require.NoError(t, db.QueryRow(`SELECT to_regclass($1) IS NOT NULL`, onlineScratchTable).Scan(&tableExists))
	assert.True(t, tableExists, "the create phase must have created the table")
}

// refuseInCreatePhase runs create as the create phase of
// createSchemaUnderAdvisoryLockThenOnline on pool, with an online phase that
// fails the test if it runs, and returns the helper's error.
func refuseInCreatePhase(t *testing.T, pool *sql.DB, create func(context.Context, schemaExecutor) error) error {
	t.Helper()
	online := func(context.Context, schemaExecutor) error {
		t.Error("the online phase must not run after a failed create phase")
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return createSchemaUnderAdvisoryLockThenOnline(ctx, pool,
		createPhaseRefuseLockID, createPhaseRefuseOnline, createPhaseRefuseStore, create, online)
}

// createPhaseRefuseStore is the store name the refusal tests pass; the error
// must carry it.
const createPhaseRefuseStore = "create phase guard scratch"

// requireCreatePhaseRefusal asserts that err is the create-phase guard's
// refusal: it wraps errConcurrentlyInCreatePhase and names the store and the
// online phase.
func requireCreatePhaseRefusal(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	require.ErrorIs(t, err, errConcurrentlyInCreatePhase)
	assert.Contains(t, err.Error(), createPhaseRefuseStore)
	assert.Contains(t, err.Error(), "online phase")
}

// buildOnlineScratchIndex creates the scratch table and its index directly on
// db, outside any create phase, and asserts the index is valid.
func buildOnlineScratchIndex(t *testing.T, db *sql.DB) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, onlineScratchCreate(ctx, db))
	_, err := db.ExecContext(ctx, onlineScratchIndexSQL)
	require.NoError(t, err)
	exists, valid := indexValidity(t, db, onlineScratchIndex)
	require.True(t, exists && valid, "the scratch index must exist and be valid before the refusal")
}

// TestCreateSchemaThenOnline_CreatePhaseRefusesConcurrently proves that the
// executor a create phase receives refuses every CONCURRENTLY statement before
// anything reaches Postgres, whatever the form of the statement, the method
// used or the state of the catalog.
func TestCreateSchemaThenOnline_CreatePhaseRefusesConcurrently(t *testing.T) {
	db := getTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	pools := openOnlinePools(t, db, 1, "cfgms_create_phase_refuse")
	pool := pools[0]

	// execAfterTable is a create phase that makes the scratch table and then
	// issues query through the executor it was given.
	execAfterTable := func(query string, args ...any) func(context.Context, schemaExecutor) error {
		return func(ctx context.Context, e schemaExecutor) error {
			if err := onlineScratchCreate(ctx, e); err != nil {
				return err
			}
			_, err := e.ExecContext(ctx, query, args...)
			return err
		}
	}

	t.Run("create index concurrently", func(t *testing.T) {
		freshOnlineScratch(t, db)
		requireCreatePhaseRefusal(t, refuseInCreatePhase(t, pool, execAfterTable(onlineScratchIndexSQL)))
		exists, _ := indexValidity(t, db, onlineScratchIndex)
		assert.False(t, exists, "a refused build must not create the index")
	})

	t.Run("lowercase create index concurrently", func(t *testing.T) {
		freshOnlineScratch(t, db)
		query := `create index concurrently if not exists ` + onlineScratchIndex + ` on ` + onlineScratchTable + ` (a)`
		requireCreatePhaseRefusal(t, refuseInCreatePhase(t, pool, execAfterTable(query)))
		exists, _ := indexValidity(t, db, onlineScratchIndex)
		assert.False(t, exists, "a refused build must not create the index")
	})

	t.Run("drop index concurrently", func(t *testing.T) {
		freshOnlineScratch(t, db)
		buildOnlineScratchIndex(t, db)
		requireCreatePhaseRefusal(t, refuseInCreatePhase(t, pool,
			execAfterTable(`DROP INDEX CONCURRENTLY IF EXISTS `+onlineScratchIndex)))
		exists, valid := indexValidity(t, db, onlineScratchIndex)
		assert.True(t, exists && valid, "a refused drop must leave the index in place")
	})

	t.Run("reindex concurrently", func(t *testing.T) {
		freshOnlineScratch(t, db)
		buildOnlineScratchIndex(t, db)
		requireCreatePhaseRefusal(t, refuseInCreatePhase(t, pool,
			execAfterTable(`REINDEX INDEX CONCURRENTLY `+onlineScratchIndex)))
		exists, valid := indexValidity(t, db, onlineScratchIndex)
		assert.True(t, exists && valid, "a refused reindex must leave the index in place")
	})

	t.Run("query context", func(t *testing.T) {
		freshOnlineScratch(t, db)
		err := refuseInCreatePhase(t, pool, func(ctx context.Context, e schemaExecutor) error {
			if err := onlineScratchCreate(ctx, e); err != nil {
				return err
			}
			rows, err := e.QueryContext(ctx, onlineScratchIndexSQL)
			if rows != nil {
				_ = rows.Close()
			}
			return err
		})
		requireCreatePhaseRefusal(t, err)
		exists, _ := indexValidity(t, db, onlineScratchIndex)
		assert.False(t, exists, "a refused build must not create the index")
	})

	t.Run("bind arguments", func(t *testing.T) {
		freshOnlineScratch(t, db)
		query := `CREATE INDEX CONCURRENTLY IF NOT EXISTS ` + onlineScratchIndex + ` ON ` + onlineScratchTable + ` (a) WHERE a > $1`
		requireCreatePhaseRefusal(t, refuseInCreatePhase(t, pool, execAfterTable(query, 1)))
		exists, _ := indexValidity(t, db, onlineScratchIndex)
		assert.False(t, exists, "a refused build must not create the index")
	})

	t.Run("multi-statement query is refused as a whole", func(t *testing.T) {
		freshOnlineScratch(t, db)
		query := `INSERT INTO ` + onlineScratchTable + ` (id, a) VALUES (1, 1); ` + onlineScratchIndexSQL
		requireCreatePhaseRefusal(t, refuseInCreatePhase(t, pool, execAfterTable(query)))
		var rows int
		require.NoError(t, db.QueryRow(`SELECT count(*) FROM `+onlineScratchTable).Scan(&rows))
		assert.Zero(t, rows, "no statement of a refused query may run")
		exists, _ := indexValidity(t, db, onlineScratchIndex)
		assert.False(t, exists, "a refused build must not create the index")
	})

	t.Run("refusal does not depend on the catalog", func(t *testing.T) {
		freshOnlineScratch(t, db)
		buildOnlineScratchIndex(t, db)
		err := refuseInCreatePhase(t, pool, func(ctx context.Context, e schemaExecutor) error {
			safe := lockSafe(e)
			if err := onlineScratchCreate(ctx, safe); err != nil {
				return err
			}
			_, err := safe.ExecContext(ctx, onlineScratchIndexSQL)
			return err
		})
		requireCreatePhaseRefusal(t, err)
	})
}

// createPhaseTextTable is the scratch table of
// TestCreateSchemaThenOnline_CreatePhaseAllowsKeywordInText.
const createPhaseTextTable = "cfgms_create_phase_text_scratch"

// TestCreateSchemaThenOnline_CreatePhaseAllowsKeywordInText proves that the
// create-phase guard reads only SQL text: CONCURRENTLY inside a comment, a
// string literal, a quoted identifier or a dollar-quoted body, or as part of a
// longer word, runs.
func TestCreateSchemaThenOnline_CreatePhaseAllowsKeywordInText(t *testing.T) {
	db := getTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	drop := func() {
		_, err := db.Exec(`DROP TABLE IF EXISTS ` + createPhaseTextTable)
		require.NoError(t, err)
	}
	drop()
	t.Cleanup(drop)
	pools := openOnlinePools(t, db, 1, "cfgms_create_phase_text")

	execs := []struct {
		name  string
		query string
		args  []any
	}{
		{"line comment", "-- CONCURRENTLY is mentioned here only\nCREATE TABLE IF NOT EXISTS " + createPhaseTextTable +
			" (id INT PRIMARY KEY, note TEXT)", nil},
		{"block comment", "/* CREATE INDEX CONCURRENTLY */ ALTER TABLE " + createPhaseTextTable +
			" ADD COLUMN IF NOT EXISTS extra INT", nil},
		{"string literal", "INSERT INTO " + createPhaseTextTable + " (id, note) VALUES (1, 'CONCURRENTLY')", nil},
		{"string literal with arguments", "INSERT INTO " + createPhaseTextTable + " (id, note) VALUES ($1, 'concurrently')", []any{2}},
		{"quoted identifier", "ALTER TABLE " + createPhaseTextTable + ` ADD COLUMN IF NOT EXISTS "CONCURRENTLY" INT`, nil},
		{"part of a longer word", "ALTER TABLE " + createPhaseTextTable + " ADD COLUMN IF NOT EXISTS concurrently_note TEXT", nil},
		{"dollar-quoted body", "INSERT INTO " + createPhaseTextTable + " (id, note) VALUES (3, $body$CONCURRENTLY$body$)", nil},
	}
	queries := []string{
		`SELECT 'CONCURRENTLY'`,
		`SELECT 1 AS "concurrently"`,
	}

	create := func(ctx context.Context, e schemaExecutor) error {
		if _, ok := e.(*createPhaseDB); !ok {
			return fmt.Errorf("create phase received %T, not the create-phase guard", e)
		}
		for _, x := range execs {
			if _, err := e.ExecContext(ctx, x.query, x.args...); err != nil {
				return fmt.Errorf("%s: %w", x.name, err)
			}
		}
		for _, q := range queries {
			rows, err := e.QueryContext(ctx, q)
			if err != nil {
				return fmt.Errorf("%s: %w", q, err)
			}
			_ = rows.Close()
		}
		return nil
	}
	require.NoError(t, createSchemaUnderAdvisoryLock(context.Background(), pools[0],
		createPhaseTextLockID, "create phase text scratch", create))

	var notes []string
	rows, err := db.Query(`SELECT note FROM ` + createPhaseTextTable + ` ORDER BY id`)
	require.NoError(t, err)
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var note string
		require.NoError(t, rows.Scan(&note))
		notes = append(notes, note)
	}
	require.NoError(t, rows.Err())
	assert.Equal(t, []string{"CONCURRENTLY", "concurrently", "CONCURRENTLY"}, notes)
	for _, column := range []string{"CONCURRENTLY", "concurrently_note", "extra"} {
		var exists bool
		require.NoError(t, db.QueryRow(`SELECT EXISTS (SELECT 1 FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2)`,
			createPhaseTextTable, column).Scan(&exists))
		assert.True(t, exists, "column %s must have been added", column)
	}
}

// TestHasConcurrentlyKeyword covers the matcher behind the create-phase guard
// without a database.
func TestHasConcurrentlyKeyword(t *testing.T) {
	cases := []struct {
		query string
		want  bool
	}{
		{onlineScratchIndexSQL, true},
		{"create unique index concurrently i on t (a)", true},
		{"DROP INDEX CONCURRENTLY IF EXISTS i", true},
		{"REINDEX INDEX CONCURRENTLY i", true},
		{"REFRESH MATERIALIZED VIEW CONCURRENTLY v", true},
		{"INSERT INTO t VALUES (1);\nCREATE INDEX CONCURRENTLY i ON t (a)", true},
		{"CREATE INDEX /* c */CONCURRENTLY i ON t (a)", true},
		{"CREATE INDEX CONCURRENTLY\"i\" ON t (a)", true},
		{"SELECT 'x'||'y'; CREATE INDEX CONCURRENTLY i ON t (a)", true},
		{"CREATE INDEX i ON t (a)", false},
		{"-- CONCURRENTLY\nCREATE INDEX i ON t (a)", false},
		{"/* CONCURRENTLY /* nested */ CONCURRENTLY */ SELECT 1", false},
		{"SELECT 'CONCURRENTLY'", false},
		{"SELECT E'it\\'s CONCURRENTLY'", false},
		{`SELECT 1 AS "CONCURRENTLY"`, false},
		{"SELECT $$CONCURRENTLY$$", false},
		{"SELECT $tag$ CONCURRENTLY $tag$", false},
		{"ALTER TABLE t ADD COLUMN concurrently_x INT", false},
		{"ALTER TABLE t ADD COLUMN notconcurrently INT", false},
		{"SELECT 1 AS a$concurrently", false},
		{"SELECT 1 AS concurrently$a", false},
		{"SELECT 1 AS \u00e9concurrently", false},
		{"SELECT 1 AS concurrently\u00e9", false},
		{"SELECT 'a'\n'CONCURRENTLY'", false},
		{"SELECT 'unterminated CONCURRENTLY", false},
		{"SELECT 1 /* unterminated CONCURRENTLY", false},
		{"CREATE INDEX CONCURRENTLY", true},
		{"CREATE INDEX\tConcurrently\ni ON t (a)", true},
		{"CREATE INDEX CONCURRENTLY(", true},
		{"", false},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, hasConcurrentlyKeyword(tc.query), "query: %q", tc.query)
	}
}
