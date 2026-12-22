// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// previousBuildEnqueue writes a queue row exactly the way the previous build's
// Enqueue did: its INSERT into cfgms_execution_queue with a JSONB payload. It is
// the previous build's statement, kept as written even after the store changes.
func previousBuildEnqueue(ctx context.Context, db *sql.DB, e *business.ExecutionQueueEntry) error {
	_, err := db.ExecContext(ctx, `INSERT INTO cfgms_execution_queue (execution_id, device_id, param_hash, state, queued_at, expires_at,
	dispatched_at, completed_at, payload)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		e.ExecutionID, e.DeviceID, e.ParamHash, e.State, e.QueuedAt.UTC(), e.ExpiresAt.UTC(),
		nullTime(e.DispatchedAt), nullTime(e.CompletedAt), string(e.Payload))
	return err
}

// queueFixture is one store on a freshly reset schema plus the values its
// older-format rows carry.
type queueFixture struct {
	db     *sql.DB
	store  *DatabaseExecutionQueueStore
	secret string
	now    time.Time
}

func newQueueFixture(t *testing.T) *queueFixture {
	t.Helper()
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewDatabaseExecutionQueueStore(db, getTestConfig())
	require.NoError(t, err)
	raw := make([]byte, 16)
	_, err = rand.Read(raw)
	require.NoError(t, err)
	return &queueFixture{db: db, store: store, secret: hex.EncodeToString(raw), now: time.Now().UTC().Truncate(time.Millisecond)}
}

func (f *queueFixture) entry(device, id, hash, state string) *business.ExecutionQueueEntry {
	return &business.ExecutionQueueEntry{
		ExecutionID: id, DeviceID: device, ParamHash: hash, State: state,
		QueuedAt: f.now, ExpiresAt: f.now.Add(time.Hour),
		Payload: []byte(fmt.Sprintf(`{"execution_id":%q,"parameters":{"db_password":%q}}`, id, f.secret)),
	}
}

// older writes e as the previous build would have, filling the times its state implies.
func (f *queueFixture) older(t *testing.T, e *business.ExecutionQueueEntry) *business.ExecutionQueueEntry {
	t.Helper()
	if e.State == business.ExecutionQueueStateDispatched && e.DispatchedAt == nil {
		at := f.now.Add(-10 * time.Minute)
		e.DispatchedAt = &at
	}
	require.NoError(t, previousBuildEnqueue(context.Background(), f.db, e))
	return e
}

func (f *queueFixture) count(t *testing.T, query string, args ...interface{}) int {
	t.Helper()
	var n int
	require.NoError(t, f.db.QueryRow(query, args...).Scan(&n))
	return n
}

func (f *queueFixture) olderState(t *testing.T, id string) string {
	t.Helper()
	var state string
	require.NoError(t, f.db.QueryRow(`SELECT state FROM cfgms_execution_queue WHERE execution_id = $1`, id).Scan(&state))
	return state
}

func entryIDs(entries []*business.ExecutionQueueEntry) []string {
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		ids = append(ids, e.ExecutionID)
	}
	return ids
}

func TestExecutionQueueStore_NewEntriesAreNotWrittenInOlderTable(t *testing.T) {
	f := newQueueFixture(t)
	require.NoError(t, f.store.Enqueue(context.Background(), f.entry("dev", "new-1", "k-1", business.ExecutionQueueStateQueued)))
	assert.Equal(t, 0, f.count(t, `SELECT count(*) FROM cfgms_execution_queue`))
	assert.Equal(t, 1, f.count(t, `SELECT count(*) FROM cfgms_execution_queue_v2 WHERE execution_id = 'new-1'`))
}

func TestExecutionQueueStore_DequeueClaimsOlderFormatEntryOnce(t *testing.T) {
	f := newQueueFixture(t)
	ctx := context.Background()
	otherDB := getTestDB(t)
	t.Cleanup(func() { _ = otherDB.Close() })
	other, err := NewDatabaseExecutionQueueStore(otherDB, getTestConfig())
	require.NoError(t, err)

	const n = 30
	for i := 0; i < n; i++ {
		e := f.entry("dev", fmt.Sprintf("old-%02d", i), fmt.Sprintf("h%d", i), business.ExecutionQueueStateQueued)
		e.QueuedAt = f.now.Add(time.Duration(2*i) * time.Millisecond)
		f.older(t, e)
	}
	fresh := f.entry("dev", "new-mid", "k-mid", business.ExecutionQueueStateQueued)
	fresh.QueuedAt = f.now.Add(3 * time.Millisecond)
	require.NoError(t, f.store.Enqueue(ctx, fresh))

	var mu sync.Mutex
	claimed := map[string]int{}
	var wg sync.WaitGroup
	for c, s := range []*DatabaseExecutionQueueStore{f.store, other, f.store, other} {
		wg.Add(1)
		go func(c int, s *DatabaseExecutionQueueStore) {
			defer wg.Done()
			callerNow := f.now.Add(time.Duration(c+1) * time.Second)
			got, err := s.Dequeue(ctx, "dev", callerNow)
			if !assert.NoError(t, err) {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for i, e := range got {
				if i > 0 {
					assert.False(t, e.QueuedAt.Before(got[i-1].QueuedAt), "entries are ordered by queued_at")
				}
				if e.DispatchedAt != nil && e.DispatchedAt.Equal(callerNow) {
					claimed[e.ExecutionID]++
				}
			}
		}(c, s)
	}
	wg.Wait()
	require.Len(t, claimed, n+1)
	for id, times := range claimed {
		assert.Equal(t, 1, times, "entry %s claimed more than once", id)
	}

	again, err := f.store.Dequeue(ctx, "dev", f.now.Add(time.Minute))
	require.NoError(t, err)
	require.Len(t, again, n+1, "unacknowledged work is re-dispatched from both formats")
	assert.Equal(t, "new-mid", again[2].ExecutionID, "formats are merged by queued_at")
	assert.Contains(t, string(again[0].Payload), f.secret, "the older payload is returned as written")
}

func TestExecutionQueueStore_DequeueExpiresOlderFormatEntry(t *testing.T) {
	f := newQueueFixture(t)
	e := f.entry("dev", "old-exp", "h", business.ExecutionQueueStateQueued)
	e.ExpiresAt = f.now.Add(-time.Minute)
	f.older(t, e)
	got, err := f.store.Dequeue(context.Background(), "dev", f.now)
	require.NoError(t, err)
	assert.Empty(t, got)
	assert.Equal(t, business.ExecutionQueueStateExpired, f.olderState(t, "old-exp"))
}

func TestExecutionQueueStore_AcknowledgeOlderFormatEntry(t *testing.T) {
	f := newQueueFixture(t)
	ctx := context.Background()
	f.older(t, f.entry("dev", "old-1", "h", business.ExecutionQueueStateDispatched))
	err := f.store.AcknowledgeCompletion(ctx, "old-1", "other-dev", business.ExecutionQueueStateCompleted, f.now)
	require.ErrorIs(t, err, business.ErrExecutionQueueEntryNotFound)
	require.NoError(t, f.store.AcknowledgeCompletion(ctx, "old-1", "dev", business.ExecutionQueueStateFailed, f.now))
	assert.Equal(t, business.ExecutionQueueStateFailed, f.olderState(t, "old-1"))
	err = f.store.AcknowledgeCompletion(ctx, "old-1", "dev", business.ExecutionQueueStateFailed, f.now)
	assert.ErrorIs(t, err, business.ErrExecutionQueueEntryNotFound)
}

func TestExecutionQueueStore_CancelOlderFormatEntry(t *testing.T) {
	f := newQueueFixture(t)
	ctx := context.Background()
	f.older(t, f.entry("dev", "old-1", "h", business.ExecutionQueueStateQueued))
	require.ErrorIs(t, f.store.Cancel(ctx, "other-dev", "old-1"), business.ErrExecutionQueueEntryNotFound)
	require.NoError(t, f.store.Cancel(ctx, "dev", "old-1"))
	assert.Equal(t, business.ExecutionQueueStateCancelled, f.olderState(t, "old-1"))
	assert.ErrorIs(t, f.store.Cancel(ctx, "dev", "old-1"), business.ErrExecutionQueueEntryNotFound)
}

func TestExecutionQueueStore_RequeueStaleCoversBothFormats(t *testing.T) {
	f := newQueueFixture(t)
	ctx := context.Background()
	f.older(t, f.entry("dev", "old-1", "h", business.ExecutionQueueStateDispatched))
	require.NoError(t, f.store.Enqueue(ctx, f.entry("dev", "new-1", "k", business.ExecutionQueueStateQueued)))
	_, err := f.db.Exec(`UPDATE cfgms_execution_queue_v2 SET state = 'dispatched', dispatched_at = $1`, f.now.Add(-10*time.Minute))
	require.NoError(t, err)

	n, err := f.store.RequeueStale(ctx, f.now.Add(-5*time.Minute))
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, business.ExecutionQueueStateQueued, f.olderState(t, "old-1"))
}

func TestExecutionQueueStore_CleanupExpiredCoversBothFormats(t *testing.T) {
	f := newQueueFixture(t)
	ctx := context.Background()
	old := f.entry("dev", "old-1", "h", business.ExecutionQueueStateQueued)
	old.ExpiresAt = f.now.Add(-time.Minute)
	f.older(t, old)
	fresh := f.entry("dev", "new-1", "k", business.ExecutionQueueStateQueued)
	fresh.ExpiresAt = f.now.Add(-time.Minute)
	require.NoError(t, f.store.Enqueue(ctx, fresh))

	n, err := f.store.CleanupExpired(ctx, f.now)
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	assert.Equal(t, business.ExecutionQueueStateExpired, f.olderState(t, "old-1"))
}

func TestExecutionQueueStore_ListAndStatsCoverBothFormats(t *testing.T) {
	f := newQueueFixture(t)
	ctx := context.Background()
	first := f.entry("dev", "old-1", "h1", business.ExecutionQueueStateDispatched)
	first.QueuedAt = f.now.Add(-2 * time.Second)
	f.older(t, first)
	middle := f.entry("dev", "new-1", "k", business.ExecutionQueueStateQueued)
	middle.QueuedAt = f.now.Add(-time.Second)
	require.NoError(t, f.store.Enqueue(ctx, middle))
	f.older(t, f.entry("dev", "old-2", "h2", business.ExecutionQueueStateQueued))
	f.older(t, f.entry("dev", "old-done", "h3", business.ExecutionQueueStateCompleted))
	f.older(t, f.entry("dev-2", "old-3", "h4", business.ExecutionQueueStateQueued))

	got, err := f.store.List(ctx, "dev")
	require.NoError(t, err)
	assert.Equal(t, []string{"old-1", "new-1", "old-2"}, entryIDs(got))
	assert.Equal(t, "h1", got[0].ParamHash)
	assert.Contains(t, string(got[0].Payload), f.secret)
	assert.NotNil(t, got[0].DispatchedAt)

	all, err := f.store.List(ctx, "")
	require.NoError(t, err)
	assert.Len(t, all, 4)

	stats, err := f.store.GetStats(ctx)
	require.NoError(t, err)
	assert.Equal(t, 5, stats.TotalEntries)
	assert.Equal(t, 3, stats.CountsByState[business.ExecutionQueueStateQueued])
	assert.Equal(t, 1, stats.CountsByState[business.ExecutionQueueStateDispatched])
	assert.Equal(t, 1, stats.CountsByState[business.ExecutionQueueStateCompleted])
	assert.Equal(t, map[string]int{"dev": 3, "dev-2": 1}, stats.DeviceQueueDepths)
}

func TestExecutionQueueStore_EnqueueRefusesRunQueuedByPreviousBuild(t *testing.T) {
	f := newQueueFixture(t)
	ctx := context.Background()
	f.older(t, f.entry("dev", "old-q", "plain-hash", business.ExecutionQueueStateQueued))
	f.older(t, f.entry("dev", "old-done", "done-hash", business.ExecutionQueueStateCompleted))

	enqueue := func(device, id, hash, olderHash string) error {
		e := f.entry(device, id, hash, business.ExecutionQueueStateQueued)
		e.OlderFormatParamHash = olderHash
		return f.store.Enqueue(ctx, e)
	}
	require.ErrorIs(t, enqueue("dev", "n1", "k-1", "plain-hash"), business.ErrDuplicateQueuedExecution)
	assert.Equal(t, 0, f.count(t, `SELECT count(*) FROM cfgms_execution_queue_v2`))
	require.NoError(t, enqueue("dev", "n2", "k-2", "done-hash"), "the older entry is not queued")
	require.NoError(t, enqueue("dev-2", "n3", "k-1", "plain-hash"), "another device")
	require.ErrorIs(t, enqueue("dev-2", "n4", "k-1", "plain-hash-2"), business.ErrDuplicateQueuedExecution)
}

func TestExecutionQueueStore_ConcurrentDuplicateEnqueue(t *testing.T) {
	f := newQueueFixture(t)
	ctx := context.Background()
	const rounds, callers = 30, 8
	for r := 0; r < rounds; r++ {
		start := make(chan struct{})
		errs := make(chan error, callers)
		for c := 0; c < callers; c++ {
			e := f.entry("dev", fmt.Sprintf("r%d-c%d", r, c), fmt.Sprintf("k-%d", r), business.ExecutionQueueStateQueued)
			go func() {
				<-start
				errs <- f.store.Enqueue(ctx, e)
			}()
		}
		close(start)
		accepted := 0
		for c := 0; c < callers; c++ {
			if err := <-errs; err == nil {
				accepted++
			} else {
				require.ErrorIs(t, err, business.ErrDuplicateQueuedExecution)
			}
		}
		require.Equal(t, 1, accepted)
	}
}

// replaceAllOlderFormat does what the caller of ExecutionQueueOlderFormatStore
// does: list, turn each entry into the current format, hand it back.
func replaceAllOlderFormat(t *testing.T, store business.ExecutionQueueOlderFormatStore) int {
	t.Helper()
	ctx := context.Background()
	total, after := 0, ""
	for {
		batch, err := store.ListOlderFormat(ctx, after, 2)
		require.NoError(t, err)
		if len(batch) == 0 {
			return total
		}
		require.LessOrEqual(t, len(batch), 2)
		for _, e := range batch {
			require.Greater(t, e.ExecutionID, after, "pages are ordered by execution ID and do not repeat")
			after = e.ExecutionID
			require.NotEqual(t, business.ExecutionQueueStateDispatched, e.State)
			e.Payload = []byte("sealed-" + e.ExecutionID)
			e.ParamHash = "k-" + e.ParamHash
			replaced, err := store.ReplaceOlderFormat(ctx, e)
			require.NoError(t, err)
			require.True(t, replaced)
			total++
		}
	}
}

func TestExecutionQueueStore_AfterUpgradeCompleteOlderFormatEntriesFinishedOnesIncludedAreReplaced(t *testing.T) {
	f := newQueueFixture(t)
	ctx := context.Background()
	states := []string{
		business.ExecutionQueueStateQueued, business.ExecutionQueueStateCompleted, business.ExecutionQueueStateFailed,
		business.ExecutionQueueStateExpired, business.ExecutionQueueStateCancelled, business.ExecutionQueueStateDispatched,
	}
	want := map[string]*business.ExecutionQueueEntry{}
	for i, state := range states {
		e := f.entry("dev", "old-"+state, "hash-"+state, state)
		e.QueuedAt = f.now.Add(time.Duration(i-10) * time.Second)
		if state == business.ExecutionQueueStateCompleted || state == business.ExecutionQueueStateFailed {
			done := f.now.Add(-time.Second)
			e.CompletedAt = &done
		}
		want[e.ExecutionID] = f.older(t, e)
	}
	// A second dispatched entry that is re-queued rather than acknowledged.
	stale := f.entry("dev", "old-stale", "hash-stale", business.ExecutionQueueStateDispatched)
	longAgo := f.now.Add(-time.Hour)
	stale.DispatchedAt = &longAgo
	want[stale.ExecutionID] = f.older(t, stale)

	assert.Equal(t, 5, replaceAllOlderFormat(t, f.store), "dispatched entries are not listed")
	assert.Equal(t, 2, f.count(t, `SELECT count(*) FROM cfgms_execution_queue`))

	ackAt := f.now
	require.NoError(t, f.store.AcknowledgeCompletion(ctx, "old-dispatched", "dev", business.ExecutionQueueStateCompleted, ackAt))
	want["old-dispatched"].State = business.ExecutionQueueStateCompleted
	want["old-dispatched"].CompletedAt = &ackAt
	n, err := f.store.RequeueStale(ctx, f.now.Add(-30*time.Minute))
	require.NoError(t, err)
	require.Equal(t, 1, n)
	want["old-stale"].State = business.ExecutionQueueStateQueued
	want["old-stale"].DispatchedAt = nil

	assert.Equal(t, 2, replaceAllOlderFormat(t, f.store))
	assert.Equal(t, 0, f.count(t, `SELECT count(*) FROM cfgms_execution_queue`))
	require.Equal(t, len(want), f.count(t, `SELECT count(*) FROM cfgms_execution_queue_v2`))

	sameTime := func(want *time.Time, got sql.NullTime, msg string) {
		if want == nil {
			assert.False(t, got.Valid, msg)
			return
		}
		assert.True(t, got.Valid && want.Equal(got.Time), msg)
	}
	for id, w := range want {
		var device, hash, state string
		var queuedAt, expiresAt time.Time
		var dispatchedAt, completedAt sql.NullTime
		var payload []byte
		require.NoError(t, f.db.QueryRow(`SELECT device_id, param_hash, state, queued_at, expires_at,
			dispatched_at, completed_at, payload FROM cfgms_execution_queue_v2 WHERE execution_id = $1`, id).
			Scan(&device, &hash, &state, &queuedAt, &expiresAt, &dispatchedAt, &completedAt, &payload))
		assert.Equal(t, w.DeviceID, device, id)
		assert.Equal(t, "k-"+w.ParamHash, hash, id)
		assert.Equal(t, w.State, state, id)
		assert.True(t, w.QueuedAt.Equal(queuedAt), id)
		assert.True(t, w.ExpiresAt.Equal(expiresAt), id)
		sameTime(w.DispatchedAt, dispatchedAt, id+" dispatched_at")
		sameTime(w.CompletedAt, completedAt, id+" completed_at")
		assert.Equal(t, "sealed-"+id, string(payload), id)
	}

	// No column of the current table holds the parameter value, as text or bytes.
	assert.Equal(t, 0, f.count(t, `SELECT count(*) FROM cfgms_execution_queue_v2 q
		WHERE strpos(q::text, $1) > 0 OR strpos(encode(q.payload, 'escape'), $1) > 0`, f.secret))
}

func TestExecutionQueueStore_ReplaceOlderFormatRefusals(t *testing.T) {
	f := newQueueFixture(t)
	ctx := context.Background()
	replacement := func(e *business.ExecutionQueueEntry, hash string) *business.ExecutionQueueEntry {
		r := *e
		r.ParamHash, r.Payload = hash, []byte("sealed")
		return &r
	}
	inOlder := func(id string) int {
		return f.count(t, `SELECT count(*) FROM cfgms_execution_queue WHERE execution_id = $1`, id)
	}

	t.Run("state changed since listing", func(t *testing.T) {
		f.older(t, f.entry("dev-a", "changed", "h", business.ExecutionQueueStateQueued))
		listed, err := f.store.ListOlderFormat(ctx, "", 10)
		require.NoError(t, err)
		require.Equal(t, []string{"changed"}, entryIDs(listed))
		require.NoError(t, f.store.Cancel(ctx, "dev-a", "changed"))
		replaced, err := f.store.ReplaceOlderFormat(ctx, replacement(listed[0], "k"))
		require.NoError(t, err)
		assert.False(t, replaced)
		assert.Equal(t, 1, inOlder("changed"))
	})
	t.Run("dispatched", func(t *testing.T) {
		e := f.older(t, f.entry("dev-b", "running", "h", business.ExecutionQueueStateDispatched))
		replaced, err := f.store.ReplaceOlderFormat(ctx, replacement(e, "k"))
		require.NoError(t, err)
		assert.False(t, replaced)
		assert.Equal(t, 1, inOlder("running"))
	})
	t.Run("gone", func(t *testing.T) {
		replaced, err := f.store.ReplaceOlderFormat(ctx, replacement(f.entry("dev-b", "absent", "h", "queued"), "k"))
		require.NoError(t, err)
		assert.False(t, replaced)
	})
	t.Run("duplicate of a queued current entry", func(t *testing.T) {
		require.NoError(t, f.store.Enqueue(ctx, f.entry("dev-c", "current", "k-same", business.ExecutionQueueStateQueued)))
		e := f.older(t, f.entry("dev-c", "older", "h", business.ExecutionQueueStateQueued))
		replaced, err := f.store.ReplaceOlderFormat(ctx, replacement(e, "k-same"))
		require.ErrorIs(t, err, business.ErrDuplicateQueuedExecution)
		assert.False(t, replaced)
		assert.Equal(t, 1, inOlder("older"))
		assert.NotContains(t, err.Error(), "k-same")
		assert.NotContains(t, err.Error(), f.secret)
	})
}

func TestExecutionQueueStore_ReplaceOlderFormatRacingCancel(t *testing.T) {
	f := newQueueFixture(t)
	ctx := context.Background()
	for i := 0; i < 100; i++ {
		id := fmt.Sprintf("race-%d", i)
		e := f.older(t, f.entry("dev", id, "h-"+id, business.ExecutionQueueStateQueued))
		r := *e
		r.ParamHash, r.Payload = "k-"+id, []byte("sealed-"+id)

		start := make(chan struct{})
		var wg sync.WaitGroup
		var cancelErr, replaceErr error
		wg.Add(2)
		go func() { defer wg.Done(); <-start; cancelErr = f.store.Cancel(ctx, "dev", id) }()
		go func() { defer wg.Done(); <-start; _, replaceErr = f.store.ReplaceOlderFormat(ctx, &r) }()
		close(start)
		wg.Wait()
		require.NoError(t, errors.Join(cancelErr, replaceErr), id)

		assert.Equal(t, 1, f.count(t, `SELECT count(*) FROM (
			SELECT state FROM cfgms_execution_queue WHERE execution_id = $1
			UNION ALL SELECT state FROM cfgms_execution_queue_v2 WHERE execution_id = $1) q`, id), id)
		assert.Equal(t, 1, f.count(t, `SELECT count(*) FROM (
			SELECT state FROM cfgms_execution_queue WHERE execution_id = $1
			UNION ALL SELECT state FROM cfgms_execution_queue_v2 WHERE execution_id = $1) q
			WHERE state = 'cancelled'`, id), id)
	}
}

// A run the previous build queued is refused whether the new Enqueue lands
// before, during or after its entry is moved to the current format.
func TestExecutionQueueStore_EnqueueRacingReplaceNeverQueuesTheRunTwice(t *testing.T) {
	f := newQueueFixture(t)
	ctx := context.Background()
	for i := 0; i < 100; i++ {
		hash := fmt.Sprintf("h-%d", i)
		old := f.older(t, f.entry("dev", fmt.Sprintf("old-%d", i), hash, business.ExecutionQueueStateQueued))
		moved := *old
		moved.ParamHash, moved.Payload = "k-"+hash, []byte("sealed")
		again := f.entry("dev", fmt.Sprintf("again-%d", i), "k-"+hash, business.ExecutionQueueStateQueued)
		again.OlderFormatParamHash = hash

		start := make(chan struct{})
		var wg sync.WaitGroup
		var enqueueErr, replaceErr error
		wg.Add(2)
		go func() { defer wg.Done(); <-start; enqueueErr = f.store.Enqueue(ctx, again) }()
		go func() { defer wg.Done(); <-start; _, replaceErr = f.store.ReplaceOlderFormat(ctx, &moved) }()
		close(start)
		wg.Wait()
		require.NoError(t, replaceErr)
		require.ErrorIs(t, enqueueErr, business.ErrDuplicateQueuedExecution)
	}
}

// Older entries whose run is already queued in the current format cannot be
// replaced yet. A whole page of them must not hide the entries behind it.
func TestExecutionQueueStore_PagingReachesEntriesBehindAPageOfDuplicates(t *testing.T) {
	f := newQueueFixture(t)
	ctx := context.Background()
	const pageSize, duplicates, others = 3, 7, 5
	for i := 0; i < duplicates; i++ {
		hash := fmt.Sprintf("k-%d", i)
		require.NoError(t, f.store.Enqueue(ctx, f.entry("dev", fmt.Sprintf("current-%d", i), hash, business.ExecutionQueueStateQueued)))
		f.older(t, f.entry("dev", fmt.Sprintf("a-dup-%d", i), hash, business.ExecutionQueueStateQueued))
	}
	for i := 0; i < others; i++ {
		f.older(t, f.entry("dev", fmt.Sprintf("b-old-%d", i), fmt.Sprintf("h-%d", i), business.ExecutionQueueStateQueued))
	}

	replaced, refused, after := 0, 0, ""
	for {
		page, err := f.store.ListOlderFormat(ctx, after, pageSize)
		require.NoError(t, err)
		if len(page) == 0 {
			break
		}
		for _, e := range page {
			after = e.ExecutionID
			e.Payload = []byte("sealed")
			ok, err := f.store.ReplaceOlderFormat(ctx, e)
			if errors.Is(err, business.ErrDuplicateQueuedExecution) {
				refused++
				continue
			}
			require.NoError(t, err)
			require.True(t, ok)
			replaced++
		}
	}
	assert.Equal(t, duplicates, refused)
	assert.Equal(t, others, replaced)
	assert.Equal(t, duplicates, f.count(t, `SELECT count(*) FROM cfgms_execution_queue`))
}

// A table whose statements fail must not stop maintenance of the other one.
func TestExecutionQueueStore_MaintenanceContinuesWhenTheOlderTableFails(t *testing.T) {
	f := newQueueFixture(t)
	ctx := context.Background()
	expired := f.entry("dev", "new-1", "k", business.ExecutionQueueStateQueued)
	expired.ExpiresAt = f.now.Add(-time.Minute)
	require.NoError(t, f.store.Enqueue(ctx, expired))

	_, err := f.db.Exec(`CREATE OR REPLACE FUNCTION cfgms_test_refuse_update() RETURNS trigger LANGUAGE plpgsql
		AS $$ BEGIN RAISE EXCEPTION 'older table refuses updates'; END $$`)
	require.NoError(t, err)
	_, err = f.db.Exec(`CREATE TRIGGER cfgms_test_refuse_update BEFORE UPDATE ON cfgms_execution_queue
		FOR EACH STATEMENT EXECUTE FUNCTION cfgms_test_refuse_update()`)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := f.db.Exec(`DROP FUNCTION IF EXISTS cfgms_test_refuse_update() CASCADE`)
		assert.NoError(t, err)
	})

	n, err := f.store.CleanupExpired(ctx, f.now)
	require.ErrorContains(t, err, "older table refuses updates")
	assert.Equal(t, 1, n)
	assert.Equal(t, 1, f.count(t, `SELECT count(*) FROM cfgms_execution_queue_v2 WHERE state = 'expired'`))
}
