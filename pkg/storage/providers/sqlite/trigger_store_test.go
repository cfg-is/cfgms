// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package sqlite_test

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/providers/database"
	"github.com/cfgis/cfgms/pkg/storage/providers/flatfile"
	"github.com/cfgis/cfgms/pkg/storage/providers/sqlite"
)

// ---- compile-time interface checks -----------------------------------------

// TestStorageProvidersImplementTriggerStore verifies that all three providers
// satisfy StorageProvider, which now includes CreateTriggerStore.
func TestStorageProvidersImplementTriggerStore(t *testing.T) {
	var _ interfaces.StorageProvider = (*flatfile.FlatFileProvider)(nil)
	var _ interfaces.StorageProvider = (*database.DatabaseProvider)(nil)
	var _ interfaces.StorageProvider = (*sqlite.SQLiteProvider)(nil)
	var _ business.TriggerStore = (*sqlite.SQLiteTriggerStore)(nil)
}

// ---- factory tests ---------------------------------------------------------

// TestCreateTriggerStorePerProvider verifies each provider's CreateTriggerStore behaviour:
// - flatfile returns ErrNotSupported (no trigger persistence in the flat-file tier)
// - database returns a real store or a connection error — never ErrNotSupported (Issue #3402)
// - SQLite returns a real *SQLiteTriggerStore
func TestCreateTriggerStorePerProvider(t *testing.T) {
	t.Run("flatfile returns ErrNotSupported", func(t *testing.T) {
		p := &flatfile.FlatFileProvider{}
		_, err := p.CreateTriggerStore(map[string]interface{}{})
		require.Error(t, err)
		// flatfile uses its own package-level ErrNotSupported (separate from business.ErrNotSupported)
		assert.ErrorIs(t, err, flatfile.ErrNotSupported)
	})

	t.Run("database does not return ErrNotSupported", func(t *testing.T) {
		// Issue #3402: DatabaseProvider now exposes a real TriggerStore.
		// Without Postgres credentials the constructor returns a connection error,
		// but it must never return business.ErrNotSupported.
		p := &database.DatabaseProvider{}
		_, err := p.CreateTriggerStore(map[string]interface{}{})
		// Either succeeds (if Postgres is reachable) or fails with a connection/config
		// error — ErrNotSupported is the only result that would be a regression here.
		if err != nil {
			assert.NotErrorIs(t, err, business.ErrNotSupported,
				"DatabaseProvider.CreateTriggerStore must not return ErrNotSupported after Issue #3402")
		}
	})

	t.Run("sqlite returns real TriggerStore", func(t *testing.T) {
		p := sqlite.NewSQLiteProvider(":memory:")
		store, err := p.CreateTriggerStore(map[string]interface{}{"path": ":memory:"})
		require.NoError(t, err)
		require.NotNil(t, store)
		t.Cleanup(func() { _ = store.Close() })
	})
}

// ---- helper ----------------------------------------------------------------

func newTestTriggerStore(t *testing.T) *sqlite.SQLiteTriggerStore {
	t.Helper()
	p := sqlite.NewSQLiteProvider(":memory:")
	store, err := p.CreateTriggerStore(map[string]interface{}{"path": ":memory:"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store.(*sqlite.SQLiteTriggerStore)
}

func testTriggerRecord(id, tenantID string) *business.TriggerRecord {
	return &business.TriggerRecord{
		ID:                 id,
		TenantID:           tenantID,
		Name:               "on-push-" + id,
		Type:               "webhook",
		Status:             "active",
		WorkflowName:       "deploy",
		WebhookPath:        "/hooks/" + id,
		WebhookMethod:      []string{"POST"},
		BearerTokenRef:     "secrets/" + tenantID + "/" + id + "/bearer",
		HMACSecretRef:      "secrets/" + tenantID + "/" + id + "/hmac",
		APICredentialRef:   "",
		BasicUsernameRef:   "",
		BasicCredentialRef: "",
		ConfigPayload:      []byte(`{"timeout":30}`),
	}
}

// ---- TestSQLiteTriggerStoreCRUD --------------------------------------------

// TestSQLiteTriggerStoreCRUD verifies store/retrieve/delete round-trip with no data loss.
func TestSQLiteTriggerStoreCRUD(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()

	rec := testTriggerRecord("trig-001", "tenant-a")
	rec.CreatedAt = time.Now().UTC().Truncate(time.Second)

	// Store
	require.NoError(t, store.StoreTrigger(ctx, rec))

	// Get — verify all fields preserved
	got, err := store.GetTrigger(ctx, "trig-001")
	require.NoError(t, err)
	assert.Equal(t, "trig-001", got.ID)
	assert.Equal(t, "tenant-a", got.TenantID)
	assert.Equal(t, "on-push-trig-001", got.Name)
	assert.Equal(t, "webhook", got.Type)
	assert.Equal(t, "active", got.Status)
	assert.Equal(t, "deploy", got.WorkflowName)
	assert.Equal(t, "/hooks/trig-001", got.WebhookPath)
	assert.Equal(t, []string{"POST"}, got.WebhookMethod)
	assert.Equal(t, "secrets/tenant-a/trig-001/bearer", got.BearerTokenRef)
	assert.Equal(t, "secrets/tenant-a/trig-001/hmac", got.HMACSecretRef)
	assert.Empty(t, got.APICredentialRef)
	assert.Empty(t, got.BasicUsernameRef)
	assert.Empty(t, got.BasicCredentialRef)
	assert.Equal(t, []byte(`{"timeout":30}`), got.ConfigPayload)
	assert.False(t, got.CreatedAt.IsZero())
	assert.False(t, got.UpdatedAt.IsZero())

	// Update — change status and verify upsert
	rec.Status = "inactive"
	require.NoError(t, store.StoreTrigger(ctx, rec))
	got2, err := store.GetTrigger(ctx, "trig-001")
	require.NoError(t, err)
	assert.Equal(t, "inactive", got2.Status)

	// Delete
	require.NoError(t, store.DeleteTrigger(ctx, "trig-001"))

	// Confirm deleted
	_, err = store.GetTrigger(ctx, "trig-001")
	assert.ErrorIs(t, err, business.ErrTriggerNotFound)
}

// ---- TestTriggerStoreTenantIsolation ---------------------------------------

// TestTriggerStoreTenantIsolation verifies that ListTriggers filtered by tenant-b
// does NOT return records belonging to tenant-a.
func TestTriggerStoreTenantIsolation(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()

	trigA := testTriggerRecord("trig-a1", "tenant-a")
	trigB := testTriggerRecord("trig-b1", "tenant-b")

	require.NoError(t, store.StoreTrigger(ctx, trigA))
	require.NoError(t, store.StoreTrigger(ctx, trigB))

	// List for tenant-b must not include tenant-a's record.
	results, err := store.ListTriggers(ctx, business.TriggerStoreFilter{TenantID: "tenant-b"})
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "trig-b1", results[0].ID)
	assert.Equal(t, "tenant-b", results[0].TenantID)

	// Symmetrically, tenant-a query must not include tenant-b's record.
	results, err = store.ListTriggers(ctx, business.TriggerStoreFilter{TenantID: "tenant-a"})
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "trig-a1", results[0].ID)
}

// ---- error path tests -------------------------------------------------------

func TestSQLiteTriggerStore_StoreTrigger_NilRecord(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	err := store.StoreTrigger(ctx, nil)
	require.Error(t, err)
}

func TestSQLiteTriggerStore_StoreTrigger_EmptyID(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	rec := testTriggerRecord("", "tenant-a")
	err := store.StoreTrigger(ctx, rec)
	require.Error(t, err)
}

func TestSQLiteTriggerStore_StoreTrigger_EmptyTenantID(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	rec := testTriggerRecord("trig-notenant", "")
	err := store.StoreTrigger(ctx, rec)
	require.Error(t, err)
}

func TestSQLiteTriggerStore_GetTrigger_NotFound(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	_, err := store.GetTrigger(ctx, "nonexistent")
	require.ErrorIs(t, err, business.ErrTriggerNotFound)
}

func TestSQLiteTriggerStore_GetTrigger_EmptyID(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	_, err := store.GetTrigger(ctx, "")
	require.Error(t, err)
}

func TestSQLiteTriggerStore_DeleteTrigger_NotFound(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	err := store.DeleteTrigger(ctx, "nonexistent")
	require.ErrorIs(t, err, business.ErrTriggerNotFound)
}

func TestSQLiteTriggerStore_DeleteTrigger_EmptyID(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	err := store.DeleteTrigger(ctx, "")
	require.Error(t, err)
}

// ---- ListTriggers filter tests ----------------------------------------------

func TestSQLiteTriggerStore_ListTriggers_ByType(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()

	webhook := testTriggerRecord("t-webhook", "tenant-x")
	webhook.Type = "webhook"
	schedule := testTriggerRecord("t-schedule", "tenant-x")
	schedule.Type = "schedule"

	require.NoError(t, store.StoreTrigger(ctx, webhook))
	require.NoError(t, store.StoreTrigger(ctx, schedule))

	results, err := store.ListTriggers(ctx, business.TriggerStoreFilter{Type: "webhook"})
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "t-webhook", results[0].ID)
}

func TestSQLiteTriggerStore_ListTriggers_ByStatus(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()

	active := testTriggerRecord("t-active", "tenant-x")
	active.Status = "active"
	disabled := testTriggerRecord("t-disabled", "tenant-x")
	disabled.Status = "disabled"

	require.NoError(t, store.StoreTrigger(ctx, active))
	require.NoError(t, store.StoreTrigger(ctx, disabled))

	results, err := store.ListTriggers(ctx, business.TriggerStoreFilter{Status: "active"})
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, "t-active", results[0].ID)
}

func TestSQLiteTriggerStore_ListTriggers_LimitOffset(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()

	for i := 0; i < 5; i++ {
		id := "t-limit-" + string(rune('0'+i))
		rec := testTriggerRecord(id, "tenant-x")
		require.NoError(t, store.StoreTrigger(ctx, rec))
	}

	results, err := store.ListTriggers(ctx, business.TriggerStoreFilter{Limit: 2})
	require.NoError(t, err)
	assert.Len(t, results, 2)

	results2, err := store.ListTriggers(ctx, business.TriggerStoreFilter{Limit: 2, Offset: 2})
	require.NoError(t, err)
	assert.Len(t, results2, 2)
	assert.NotEqual(t, results[0].ID, results2[0].ID)
}

func TestSQLiteTriggerStore_ListTriggers_Empty(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()

	results, err := store.ListTriggers(ctx, business.TriggerStoreFilter{})
	require.NoError(t, err)
	assert.Empty(t, results)
}

// TestSQLiteTriggerStore_StoreTriggerUpdatedAtAdvances: a write stores an updated_at
// later than the stored one, even when the stored value is ahead of this writer's clock,
// so another node's reconcile and a fire record's conditional write see the change.
func TestSQLiteTriggerStore_StoreTriggerUpdatedAtAdvances(t *testing.T) {
	dir := t.TempDir()
	p := sqlite.NewSQLiteProvider(dir)
	created, err := p.CreateTriggerStore(map[string]interface{}{"path": filepath.Join(dir, "triggers.db")})
	require.NoError(t, err)
	t.Cleanup(func() { _ = created.Close() })
	store := created.(*sqlite.SQLiteTriggerStore)
	ctx := context.Background()

	require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("adv-1", "tenant-a")))
	read, err := store.GetTrigger(ctx, "adv-1")
	require.NoError(t, err)
	future := time.Now().UTC().Add(time.Hour)
	ok, err := store.UpdateTriggerState(ctx, "adv-1", business.TriggerVersion{UpdatedAt: read.UpdatedAt}, read.Status, read.ConfigPayload, future)
	require.NoError(t, err)
	require.True(t, ok)

	rec := testTriggerRecord("adv-1", "tenant-a")
	rec.Name = "renamed"
	require.NoError(t, store.StoreTrigger(ctx, rec))
	got, err := store.GetTrigger(ctx, "adv-1")
	require.NoError(t, err)
	assert.Equal(t, "renamed", got.Name)
	assert.True(t, got.UpdatedAt.After(future), "updated_at %s must be after the stored %s", got.UpdatedAt, future)
	assert.True(t, rec.UpdatedAt.Equal(got.UpdatedAt), "the record carries the stored updated_at")
}

// TestSQLiteTriggerStore_ConcurrentStoreTriggerUpdatedAtDistinct: writers on two pools
// over one file store the same trigger at once; every write succeeds and every write
// stores an updated_at no other write stored.
func TestSQLiteTriggerStore_ConcurrentStoreTriggerUpdatedAtDistinct(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "triggers.db")
	stores := make([]*sqlite.SQLiteTriggerStore, 2)
	for i := range stores {
		created, err := sqlite.NewSQLiteProvider(dir).CreateTriggerStore(map[string]interface{}{"path": path})
		require.NoError(t, err)
		t.Cleanup(func() { _ = created.Close() })
		stores[i] = created.(*sqlite.SQLiteTriggerStore)
	}
	ctx := context.Background()
	const writers, writes = 6, 10
	stamps := make(chan time.Time, writers*writes)
	errs := make(chan error, writers*writes)
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(store *sqlite.SQLiteTriggerStore) {
			defer wg.Done()
			for i := 0; i < writes; i++ {
				rec := testTriggerRecord("conc-1", "tenant-a")
				if err := store.StoreTrigger(ctx, rec); err != nil {
					errs <- err
					continue
				}
				stamps <- rec.UpdatedAt
			}
		}(stores[w%len(stores)])
	}
	wg.Wait()
	close(stamps)
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	seen := make(map[string]bool, writers*writes)
	for ts := range stamps {
		key := ts.UTC().Format(time.RFC3339Nano)
		assert.False(t, seen[key], "updated_at %s stored twice", key)
		seen[key] = true
	}
	assert.Len(t, seen, writers*writes)
}

// TestSQLiteTriggerStore_UpdateTriggerState: the conditional update changes only status
// and payload of an existing, unchanged record, keeps updated_at unless asked, never
// creates a record and refuses a record changed since it was read.
func TestSQLiteTriggerStore_UpdateTriggerState(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("cas-1", "tenant-a")))
	read, err := store.GetTrigger(ctx, "cas-1")
	require.NoError(t, err)

	ok, err := store.UpdateTriggerState(ctx, "cas-1", business.TriggerVersion{UpdatedAt: read.UpdatedAt}, "inactive", []byte(`{"v":2}`), time.Time{})
	require.NoError(t, err)
	require.True(t, ok)
	got, err := store.GetTrigger(ctx, "cas-1")
	require.NoError(t, err)
	assert.Equal(t, "inactive", got.Status)
	assert.Equal(t, []byte(`{"v":2}`), got.ConfigPayload)
	assert.True(t, got.UpdatedAt.Equal(read.UpdatedAt), "updated_at is kept")
	assert.Equal(t, read.BearerTokenRef, got.BearerTokenRef)
	assert.Equal(t, read.HMACSecretRef, got.HMACSecretRef)

	ok, err = store.UpdateTriggerState(ctx, "cas-1", business.TriggerVersion{UpdatedAt: read.UpdatedAt, ConfigPayload: read.ConfigPayload}, "paused", []byte(`{}`), time.Time{})
	require.NoError(t, err)
	assert.False(t, ok, "a payload changed since it was read is not replaced")
	bumped := read.UpdatedAt.Add(time.Second)
	ok, err = store.UpdateTriggerState(ctx, "cas-1", business.TriggerVersion{UpdatedAt: got.UpdatedAt, ConfigPayload: got.ConfigPayload}, "active", []byte(`{}`), bumped)
	require.NoError(t, err)
	require.True(t, ok)
	ok, err = store.UpdateTriggerState(ctx, "cas-1", business.TriggerVersion{UpdatedAt: read.UpdatedAt}, "active", []byte(`{}`), time.Time{})
	require.NoError(t, err)
	assert.False(t, ok, "a record changed since it was read is not updated")

	require.NoError(t, store.DeleteTrigger(ctx, "cas-1"))
	ok, err = store.UpdateTriggerState(ctx, "cas-1", business.TriggerVersion{UpdatedAt: bumped}, "active", []byte(`{}`), time.Time{})
	require.NoError(t, err)
	assert.False(t, ok)
	_, err = store.GetTrigger(ctx, "cas-1")
	assert.ErrorIs(t, err, business.ErrTriggerNotFound, "a deleted record is never re-created")
}

// TestSQLiteTriggerStore_StoreTriggerIfUnchanged: the conditional full-record write
// applies to an unchanged record only, advances updated_at, keeps created_at, and never
// creates a record.
func TestSQLiteTriggerStore_StoreTriggerIfUnchanged(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("cond-1", "tenant-a")))
	read, err := store.GetTrigger(ctx, "cond-1")
	require.NoError(t, err)

	next := testTriggerRecord("cond-1", "tenant-a")
	next.Name, next.Status, next.ConfigPayload = "renamed", "inactive", []byte(`{"v":3}`)
	next.HMACSecretRef = ""
	ok, err := store.StoreTriggerIfUnchanged(ctx, next, read.UpdatedAt)
	require.NoError(t, err)
	require.True(t, ok)
	got, err := store.GetTrigger(ctx, "cond-1")
	require.NoError(t, err)
	assert.Equal(t, "renamed", got.Name)
	assert.Equal(t, "inactive", got.Status)
	assert.Equal(t, []byte(`{"v":3}`), got.ConfigPayload)
	assert.Empty(t, got.HMACSecretRef, "the whole record is written")
	assert.True(t, got.UpdatedAt.After(read.UpdatedAt), "updated_at advances")
	assert.True(t, next.UpdatedAt.Equal(got.UpdatedAt), "the record carries the stored updated_at")
	assert.True(t, got.CreatedAt.Equal(read.CreatedAt), "created_at is kept")
	assert.True(t, next.CreatedAt.Equal(read.CreatedAt))

	stale := testTriggerRecord("cond-1", "tenant-a")
	stale.Name = "stale"
	ok, err = store.StoreTriggerIfUnchanged(ctx, stale, read.UpdatedAt)
	require.NoError(t, err)
	assert.False(t, ok, "a record changed since it was read is not written")
	after, err := store.GetTrigger(ctx, "cond-1")
	require.NoError(t, err)
	assert.Equal(t, "renamed", after.Name)
	assert.True(t, after.UpdatedAt.Equal(got.UpdatedAt), "the refused write leaves the record alone")

	ok, err = store.StoreTriggerIfUnchanged(ctx, testTriggerRecord("cond-missing", "tenant-a"), read.UpdatedAt)
	require.NoError(t, err)
	assert.False(t, ok)
	_, err = store.GetTrigger(ctx, "cond-missing")
	assert.ErrorIs(t, err, business.ErrTriggerNotFound, "a missing record is never created")

	_, err = store.StoreTriggerIfUnchanged(ctx, nil, read.UpdatedAt)
	assert.Error(t, err)
	_, err = store.StoreTriggerIfUnchanged(ctx, &business.TriggerRecord{TenantID: "tenant-a"}, read.UpdatedAt)
	assert.Error(t, err)
}

// TestSQLiteTriggerStore_StoreTriggerIfUnchangedAfterFutureStamp: when the stored
// updated_at is ahead of this writer's clock, the conditional write still stores a later
// one, so other nodes see the change.
func TestSQLiteTriggerStore_StoreTriggerIfUnchangedAfterFutureStamp(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("cond-2", "tenant-a")))
	read, err := store.GetTrigger(ctx, "cond-2")
	require.NoError(t, err)
	future := time.Now().UTC().Add(time.Hour)
	ok, err := store.UpdateTriggerState(ctx, "cond-2", business.TriggerVersion{UpdatedAt: read.UpdatedAt}, read.Status, read.ConfigPayload, future)
	require.NoError(t, err)
	require.True(t, ok)

	rec := testTriggerRecord("cond-2", "tenant-a")
	ok, err = store.StoreTriggerIfUnchanged(ctx, rec, future)
	require.NoError(t, err)
	require.True(t, ok)
	assert.True(t, rec.UpdatedAt.After(future), "updated_at %s must be after the stored %s", rec.UpdatedAt, future)
}

// TestSQLiteTriggerStore_InsertTriggerIsInsertOnly: InsertTrigger creates a record,
// and an insert of a taken id (here naming another tenant) writes nothing and reports
// false, leaving the first record whole.
func TestSQLiteTriggerStore_InsertTriggerIsInsertOnly(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	first := testTriggerRecord("ins-1", "tenant-a")
	first.Status = "inactive"
	ok, err := store.InsertTrigger(ctx, first)
	require.NoError(t, err)
	require.True(t, ok)
	got, err := store.GetTrigger(ctx, "ins-1")
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", got.TenantID)
	assert.Equal(t, first.Name, got.Name)
	assert.Equal(t, "inactive", got.Status)
	assert.Equal(t, first.HMACSecretRef, got.HMACSecretRef)
	assert.Equal(t, first.WebhookMethod, got.WebhookMethod)
	assert.Equal(t, first.ConfigPayload, got.ConfigPayload)
	assert.True(t, first.UpdatedAt.Equal(got.UpdatedAt), "the record carries the stored updated_at")
	assert.True(t, first.CreatedAt.Equal(got.CreatedAt))

	other := testTriggerRecord("ins-1", "tenant-b")
	other.Status, other.ConfigPayload = "active", []byte(`{"owner":"mallory"}`)
	ok, err = store.InsertTrigger(ctx, other)
	require.NoError(t, err)
	assert.False(t, ok, "a taken id is never replaced")
	kept, err := store.GetTrigger(ctx, "ins-1")
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", kept.TenantID)
	assert.Equal(t, "inactive", kept.Status)
	assert.Equal(t, first.ConfigPayload, kept.ConfigPayload)
	assert.True(t, kept.UpdatedAt.Equal(got.UpdatedAt), "the refused insert leaves the record alone")

	_, err = store.InsertTrigger(ctx, nil)
	assert.Error(t, err)
	_, err = store.InsertTrigger(ctx, &business.TriggerRecord{TenantID: "tenant-a"})
	assert.Error(t, err)
	_, err = store.InsertTrigger(ctx, &business.TriggerRecord{ID: "ins-2"})
	assert.Error(t, err)
}

// TestSQLiteTriggerStore_ClaimScheduleDue: of many claims of one due time at once exactly one is
// given, a later due time is claimed again, and a delete of the trigger removes the claim.
func TestSQLiteTriggerStore_ClaimScheduleDue(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("sq-claim", "tenant-a")))
	due := time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)
	through := due.Add(1500 * time.Microsecond)

	const nodes = 16
	type answer struct {
		claimed bool
		through time.Time
		err     error
	}
	answers := make(chan answer, nodes)
	for range nodes {
		go func() {
			claimed, at, err := store.ClaimScheduleDue(ctx, "sq-claim", due, through)
			answers <- answer{claimed, at, err}
		}()
	}
	given := 0
	for range nodes {
		got := <-answers
		require.NoError(t, got.err)
		if got.claimed {
			given++
			continue
		}
		assert.True(t, through.Equal(got.through), "%s", got.through)
	}
	assert.Equal(t, 1, given)

	claimed, at, err := store.ClaimScheduleDue(ctx, "sq-claim", through, through.Add(time.Hour))
	require.NoError(t, err)
	assert.False(t, claimed, "a claim through a due time covers it")
	assert.True(t, through.Equal(at))
	claimed, _, err = store.ClaimScheduleDue(ctx, "sq-claim", due.Add(24*time.Hour), due.Add(25*time.Hour))
	require.NoError(t, err)
	assert.True(t, claimed)

	require.NoError(t, store.DeleteTrigger(ctx, "sq-claim"))
	claimed, at, err = store.ClaimScheduleDue(ctx, "sq-claim", due, through)
	require.NoError(t, err)
	assert.False(t, claimed, "a deleted trigger gets no claim")
	assert.True(t, through.Equal(at), "%s: no due time is left", at)
	require.ErrorIs(t, store.DeleteTrigger(ctx, "sq-claim"), business.ErrTriggerNotFound)
	require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("sq-claim", "tenant-a")))
	claimed, _, err = store.ClaimScheduleDue(ctx, "sq-claim", due, through)
	require.NoError(t, err)
	assert.True(t, claimed, "the claim went with the trigger")

	_, _, err = store.ClaimScheduleDue(ctx, "", due, through)
	require.Error(t, err)
}

// TestSQLiteTriggerStore_ADeleteLeavesNoClaim: whichever of a claim and a delete at the same
// time comes first, no claim is left: a new trigger with that ID can claim the same due time.
func TestSQLiteTriggerStore_ADeleteLeavesNoClaim(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	due := time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)
	for range 25 {
		require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("sq-gone", "tenant-a")))
		claimErr := make(chan error, 1)
		go func() {
			_, _, err := store.ClaimScheduleDue(ctx, "sq-gone", due, due)
			claimErr <- err
		}()
		require.NoError(t, store.DeleteTrigger(ctx, "sq-gone"))
		require.NoError(t, <-claimErr)

		require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("sq-gone", "tenant-a")))
		claimed, _, err := store.ClaimScheduleDue(ctx, "sq-gone", due, due)
		require.NoError(t, err)
		require.True(t, claimed)
		require.NoError(t, store.DeleteTrigger(ctx, "sq-gone"))
	}
}
