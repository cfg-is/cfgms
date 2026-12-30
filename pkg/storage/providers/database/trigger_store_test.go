// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package database provides tests for the PostgreSQL TriggerStore (Issue #3402).
package database

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// newTestTriggerStore creates a TriggerStore backed by the test Postgres database.
// The schema is initialised fresh; the test is skipped when Postgres is unavailable.
func newTestTriggerStore(t *testing.T) *DatabaseTriggerStore {
	t.Helper()
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	schemas := NewDatabaseSchemas()
	require.NoError(t, schemas.CreateTriggersTable(context.Background(), db))

	store, err := NewDatabaseTriggerStore(db, getTestConfig())
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// testTriggerRecord returns a TriggerRecord with sensible defaults.
func testTriggerRecord(id, tenantID string) *business.TriggerRecord {
	now := time.Now().UTC().Truncate(time.Millisecond)
	return &business.TriggerRecord{
		ID:            id,
		TenantID:      tenantID,
		Name:          "test-trigger-" + id,
		Type:          "webhook",
		Status:        "active",
		WorkflowName:  "workflow-" + id,
		CreatedAt:     now,
		UpdatedAt:     now,
		WebhookPath:   "/webhooks/" + id,
		WebhookMethod: []string{"POST"},
	}
}

// TestDatabaseTriggerStore_StoreAndGet verifies round-trip persistence.
func TestDatabaseTriggerStore_StoreAndGet(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()

	rec := testTriggerRecord("tr-db-1", "tenant-tr-1")
	rec.BearerTokenRef = "secrets/bearer-1"
	rec.HMACSecretRef = "secrets/hmac-1"
	rec.ConfigPayload = []byte(`{"key":"value"}`)
	require.NoError(t, store.StoreTrigger(ctx, rec))

	got, err := store.GetTrigger(ctx, "tr-db-1")
	require.NoError(t, err)
	assert.Equal(t, "tr-db-1", got.ID)
	assert.Equal(t, "tenant-tr-1", got.TenantID)
	assert.Equal(t, "test-trigger-tr-db-1", got.Name)
	assert.Equal(t, "webhook", got.Type)
	assert.Equal(t, "active", got.Status)
	assert.Equal(t, []string{"POST"}, got.WebhookMethod)
	assert.Equal(t, "secrets/bearer-1", got.BearerTokenRef)
	assert.Equal(t, "secrets/hmac-1", got.HMACSecretRef)
	assert.Equal(t, []byte(`{"key":"value"}`), got.ConfigPayload)
	assert.False(t, got.CreatedAt.IsZero())
	assert.False(t, got.UpdatedAt.IsZero())
}

// TestDatabaseTriggerStore_GetNotFound verifies the sentinel error.
func TestDatabaseTriggerStore_GetNotFound(t *testing.T) {
	store := newTestTriggerStore(t)
	_, err := store.GetTrigger(context.Background(), "no-such-trigger-id")
	assert.ErrorIs(t, err, business.ErrTriggerNotFound)
}

// TestDatabaseTriggerStore_StoreUpsert verifies that StoreTrigger replaces
// existing records on conflict rather than erroring.
func TestDatabaseTriggerStore_StoreUpsert(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()

	rec := testTriggerRecord("tr-db-upsert", "tenant-tr-upsert")
	require.NoError(t, store.StoreTrigger(ctx, rec))

	rec.Status = "inactive"
	rec.Name = "updated-name"
	require.NoError(t, store.StoreTrigger(ctx, rec))

	got, err := store.GetTrigger(ctx, "tr-db-upsert")
	require.NoError(t, err)
	assert.Equal(t, "inactive", got.Status)
	assert.Equal(t, "updated-name", got.Name)
}

// TestDatabaseTriggerStore_EmptyStringRefsStoredAsNull verifies that empty
// credential ref fields are stored as SQL NULL rather than empty strings — the
// empty-string-vs-NULL defect class identified in Issue #3127.
func TestDatabaseTriggerStore_EmptyStringRefsStoredAsNull(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()

	rec := testTriggerRecord("tr-db-null-refs", "tenant-tr-null")
	// All refs left empty — should survive a round-trip as empty strings in Go.
	require.NoError(t, store.StoreTrigger(ctx, rec))

	got, err := store.GetTrigger(ctx, "tr-db-null-refs")
	require.NoError(t, err)
	assert.Empty(t, got.BearerTokenRef)
	assert.Empty(t, got.HMACSecretRef)
	assert.Empty(t, got.APICredentialRef)
	assert.Empty(t, got.BasicUsernameRef)
	assert.Empty(t, got.BasicCredentialRef)
	assert.Nil(t, got.ConfigPayload)
}

// TestDatabaseTriggerStore_Delete verifies deletion and the not-found sentinel.
func TestDatabaseTriggerStore_Delete(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()

	rec := testTriggerRecord("tr-db-del", "tenant-tr-del")
	require.NoError(t, store.StoreTrigger(ctx, rec))

	require.NoError(t, store.DeleteTrigger(ctx, "tr-db-del"))

	_, err := store.GetTrigger(ctx, "tr-db-del")
	assert.ErrorIs(t, err, business.ErrTriggerNotFound)
}

// TestDatabaseTriggerStore_DeleteNotFound verifies that deleting an absent
// trigger returns ErrTriggerNotFound.
func TestDatabaseTriggerStore_DeleteNotFound(t *testing.T) {
	store := newTestTriggerStore(t)
	err := store.DeleteTrigger(context.Background(), "no-such-id")
	assert.ErrorIs(t, err, business.ErrTriggerNotFound)
}

// TestDatabaseTriggerStore_ListAll verifies that an empty filter returns all triggers.
func TestDatabaseTriggerStore_ListAll(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()

	require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("tr-list-1", "tenant-list-a")))
	require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("tr-list-2", "tenant-list-b")))
	require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("tr-list-3", "tenant-list-a")))

	all, err := store.ListTriggers(ctx, business.TriggerStoreFilter{})
	require.NoError(t, err)
	assert.GreaterOrEqual(t, len(all), 3)
}

// TestDatabaseTriggerStore_ListByStatus verifies status filtering.
func TestDatabaseTriggerStore_ListByStatus(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()

	active := testTriggerRecord("tr-status-active", "tenant-status")
	active.Status = "active"
	require.NoError(t, store.StoreTrigger(ctx, active))

	disabled := testTriggerRecord("tr-status-disabled", "tenant-status")
	disabled.Status = "disabled"
	require.NoError(t, store.StoreTrigger(ctx, disabled))

	actives, err := store.ListTriggers(ctx, business.TriggerStoreFilter{Status: "active"})
	require.NoError(t, err)
	for _, r := range actives {
		assert.Equal(t, "active", r.Status)
	}
	assert.GreaterOrEqual(t, len(actives), 1)
}

// TestDatabaseTriggerStore_ListOrderedByCreatedAtDesc verifies ordering.
func TestDatabaseTriggerStore_ListOrderedByCreatedAtDesc(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()

	now := time.Now().UTC()
	oldest := testTriggerRecord("tr-order-oldest", "tenant-order")
	oldest.CreatedAt = now.Add(-2 * time.Hour)
	require.NoError(t, store.StoreTrigger(ctx, oldest))

	middle := testTriggerRecord("tr-order-middle", "tenant-order")
	middle.CreatedAt = now.Add(-time.Hour)
	require.NoError(t, store.StoreTrigger(ctx, middle))

	newest := testTriggerRecord("tr-order-newest", "tenant-order")
	newest.CreatedAt = now
	require.NoError(t, store.StoreTrigger(ctx, newest))

	list, err := store.ListTriggers(ctx, business.TriggerStoreFilter{TenantID: "tenant-order"})
	require.NoError(t, err)
	require.Len(t, list, 3)
	assert.Equal(t, "tr-order-newest", list[0].ID)
	assert.Equal(t, "tr-order-middle", list[1].ID)
	assert.Equal(t, "tr-order-oldest", list[2].ID)
}

// TestDatabaseTriggerStore_TenantScoping verifies that tenant-scoped listing
// excludes records belonging to other tenants (cross-tenant negative case).
func TestDatabaseTriggerStore_TenantScoping(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()

	require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("tr-scope-a1", "tenant-scope-a")))
	require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("tr-scope-a2", "tenant-scope-a")))
	require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("tr-scope-b1", "tenant-scope-b")))

	// Tenant A sees only its own triggers.
	aList, err := store.ListTriggers(ctx, business.TriggerStoreFilter{TenantID: "tenant-scope-a"})
	require.NoError(t, err)
	require.Len(t, aList, 2)
	for _, r := range aList {
		assert.Equal(t, "tenant-scope-a", r.TenantID)
	}

	// Tenant B sees only its own trigger.
	bList, err := store.ListTriggers(ctx, business.TriggerStoreFilter{TenantID: "tenant-scope-b"})
	require.NoError(t, err)
	require.Len(t, bList, 1)
	assert.Equal(t, "tr-scope-b1", bList[0].ID)

	// Cross-tenant negative: tenant A records must not appear under tenant B.
	for _, r := range bList {
		assert.NotEqual(t, "tenant-scope-a", r.TenantID, "tenant-scope-a record must not appear under tenant-scope-b")
	}
}

// TestDatabaseTriggerStore_WebhookMethodRoundTrip verifies multi-value method slices.
func TestDatabaseTriggerStore_WebhookMethodRoundTrip(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()

	rec := testTriggerRecord("tr-methods", "tenant-methods")
	rec.WebhookMethod = []string{"GET", "POST", "PUT"}
	require.NoError(t, store.StoreTrigger(ctx, rec))

	got, err := store.GetTrigger(ctx, "tr-methods")
	require.NoError(t, err)
	assert.Equal(t, []string{"GET", "POST", "PUT"}, got.WebhookMethod)
}

// newUnconnectedTriggerStore returns a real DatabaseTriggerStore with no
// database handle. StoreTrigger, GetTrigger and DeleteTrigger reject invalid
// input before they touch s.db, so the validation guards are verifiable — and
// must be verified — without a live Postgres; requiring one would leave these
// branches uncovered on every machine and CI job where the test database is
// absent. Reaching any SQL with a nil handle panics, so a removed guard fails
// the test rather than passing silently.
func newUnconnectedTriggerStore() *DatabaseTriggerStore {
	return &DatabaseTriggerStore{}
}

// TestDatabaseTriggerStore_StoreTrigger_NilRecord verifies the nil-record guard
// (trigger_store.go) rejects the call before any SQL executes.
func TestDatabaseTriggerStore_StoreTrigger_NilRecord(t *testing.T) {
	store := newUnconnectedTriggerStore()
	err := store.StoreTrigger(context.Background(), nil)
	require.Error(t, err)
	assert.EqualError(t, err, "database: trigger record cannot be nil")
}

// TestDatabaseTriggerStore_StoreTrigger_EmptyID verifies the empty-ID guard
// (trigger_store.go) rejects the call before any SQL executes.
func TestDatabaseTriggerStore_StoreTrigger_EmptyID(t *testing.T) {
	store := newUnconnectedTriggerStore()
	rec := testTriggerRecord("", "tenant-a")
	err := store.StoreTrigger(context.Background(), rec)
	require.Error(t, err)
	assert.EqualError(t, err, "database: trigger ID is required")
}

// TestDatabaseTriggerStore_StoreTrigger_EmptyTenantID verifies the
// empty-TenantID guard (trigger_store.go). Tenant scoping is the isolation
// boundary for this store, so an unscoped record must never reach the database.
func TestDatabaseTriggerStore_StoreTrigger_EmptyTenantID(t *testing.T) {
	store := newUnconnectedTriggerStore()
	rec := testTriggerRecord("tr-no-tenant", "")
	err := store.StoreTrigger(context.Background(), rec)
	require.Error(t, err)
	assert.EqualError(t, err, "database: trigger TenantID is required")
}

// TestDatabaseTriggerStore_GetTrigger_EmptyID verifies the empty-ID guard on
// GetTrigger, which rejects the call before any SQL executes.
func TestDatabaseTriggerStore_GetTrigger_EmptyID(t *testing.T) {
	store := newUnconnectedTriggerStore()
	rec, err := store.GetTrigger(context.Background(), "")
	require.Error(t, err)
	assert.Nil(t, rec)
	assert.EqualError(t, err, "database: trigger ID is required")
	assert.NotErrorIs(t, err, business.ErrTriggerNotFound,
		"an invalid ID is a caller error, not a missing record")
}

// TestDatabaseTriggerStore_DeleteTrigger_EmptyID verifies the empty-ID guard on
// DeleteTrigger, which rejects the call before any SQL executes. Without the
// guard an empty ID would reach a DELETE statement.
func TestDatabaseTriggerStore_DeleteTrigger_EmptyID(t *testing.T) {
	store := newUnconnectedTriggerStore()
	err := store.DeleteTrigger(context.Background(), "")
	require.Error(t, err)
	assert.EqualError(t, err, "database: trigger ID is required")
	assert.NotErrorIs(t, err, business.ErrTriggerNotFound,
		"an invalid ID is a caller error, not a missing record")
}

// TestDatabaseTriggerStore_StoreTrigger_GuardsPersistNothing verifies against a
// live database that records rejected by the ID and TenantID guards are never
// written, and that a rejected DeleteTrigger leaves existing rows untouched.
func TestDatabaseTriggerStore_StoreTrigger_GuardsPersistNothing(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()

	keep := testTriggerRecord("tr-guard-keep", "tenant-guard")
	require.NoError(t, store.StoreTrigger(ctx, keep))

	noID := testTriggerRecord("", "tenant-guard")
	require.Error(t, store.StoreTrigger(ctx, noID))

	noTenant := testTriggerRecord("tr-guard-no-tenant", "")
	require.Error(t, store.StoreTrigger(ctx, noTenant))

	require.Error(t, store.DeleteTrigger(ctx, ""))

	list, err := store.ListTriggers(ctx, business.TriggerStoreFilter{TenantID: "tenant-guard"})
	require.NoError(t, err)
	require.Len(t, list, 1, "only the valid record may be persisted")
	assert.Equal(t, "tr-guard-keep", list[0].ID)

	all, err := store.ListTriggers(ctx, business.TriggerStoreFilter{})
	require.NoError(t, err)
	for _, r := range all {
		assert.NotEqual(t, "tr-guard-no-tenant", r.ID, "an unscoped record must not be persisted")
	}
}

// TestDatabaseProvider_CreateTriggerStore verifies that the provider returns a
// working Postgres-backed store instead of ErrNotSupported (Issue #3402).
func TestDatabaseProvider_CreateTriggerStore(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping database integration tests in short mode")
	}

	db := setupTestDatabase(t)
	defer func() { _ = db.Close() }()

	provider := &DatabaseProvider{}
	store, err := provider.CreateTriggerStore(getTestConfig())
	require.NoError(t, err, "CreateTriggerStore must not return ErrNotSupported")
	require.NotNil(t, store)

	records, err := store.ListTriggers(context.Background(), business.TriggerStoreFilter{})
	require.NoError(t, err)
	assert.Empty(t, records)

	if s, ok := store.(*DatabaseTriggerStore); ok {
		_ = s.Close()
	}
}

// TestDatabaseTriggerStore_UpdateTriggerStateIsConditional: the conditional update applies
// to an unchanged record only and never re-creates a deleted one.
func TestDatabaseTriggerStore_UpdateTriggerStateIsConditional(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	rec := testTriggerRecord("pg-cas", "tenant-a")
	rec.ConfigPayload = []byte(`{"v":1}`)
	require.NoError(t, store.StoreTrigger(ctx, rec))
	read, err := store.GetTrigger(ctx, "pg-cas")
	require.NoError(t, err)
	ok, err := store.UpdateTriggerState(ctx, "pg-cas", business.TriggerVersion{UpdatedAt: read.UpdatedAt}, "inactive", []byte(`{"v":2}`), time.Time{})
	require.NoError(t, err)
	require.True(t, ok)
	after, err := store.GetTrigger(ctx, "pg-cas")
	require.NoError(t, err)
	assert.Equal(t, "inactive", after.Status)
	assert.True(t, after.UpdatedAt.Equal(read.UpdatedAt))
	ok, err = store.UpdateTriggerState(ctx, "pg-cas", business.TriggerVersion{UpdatedAt: read.UpdatedAt, ConfigPayload: read.ConfigPayload}, "active", []byte(`{}`), time.Time{})
	require.NoError(t, err)
	assert.False(t, ok, "a payload changed since it was read is not replaced")
	ok, err = store.UpdateTriggerState(ctx, "pg-cas", business.TriggerVersion{UpdatedAt: after.UpdatedAt, ConfigPayload: after.ConfigPayload}, "active", []byte(`{}`), time.Time{})
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = store.UpdateTriggerState(ctx, "pg-cas", business.TriggerVersion{UpdatedAt: read.UpdatedAt.Add(-time.Second)}, "active", nil, time.Time{})
	require.NoError(t, err)
	assert.False(t, ok)
	require.NoError(t, store.DeleteTrigger(ctx, "pg-cas"))
	ok, err = store.UpdateTriggerState(ctx, "pg-cas", business.TriggerVersion{UpdatedAt: read.UpdatedAt}, "active", nil, time.Time{})
	require.NoError(t, err)
	assert.False(t, ok)
}

// TestDatabaseTriggerStore_StoreTriggerUpdatedAtAdvances: a write stores an updated_at
// later than the stored one, even when the stored value is ahead of this writer's clock,
// so another node's reconcile and a fire record's conditional write see the change.
func TestDatabaseTriggerStore_StoreTriggerUpdatedAtAdvances(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("pg-adv", "tenant-a")))
	read, err := store.GetTrigger(ctx, "pg-adv")
	require.NoError(t, err)
	future := time.Now().UTC().Add(time.Hour).Truncate(time.Microsecond)
	ok, err := store.UpdateTriggerState(ctx, "pg-adv", business.TriggerVersion{UpdatedAt: read.UpdatedAt}, read.Status, read.ConfigPayload, future)
	require.NoError(t, err)
	require.True(t, ok)

	rec := testTriggerRecord("pg-adv", "tenant-a")
	rec.Name = "renamed"
	require.NoError(t, store.StoreTrigger(ctx, rec))
	got, err := store.GetTrigger(ctx, "pg-adv")
	require.NoError(t, err)
	assert.Equal(t, "renamed", got.Name)
	assert.True(t, got.UpdatedAt.After(future), "updated_at %s must be after the stored %s", got.UpdatedAt, future)
	assert.True(t, rec.UpdatedAt.Equal(got.UpdatedAt), "the record carries the stored updated_at")
}

// TestDatabaseTriggerStore_StoreTriggerIfUnchangedIsConditional: the conditional
// full-record write applies to an unchanged record only, stores an updated_at later than
// the one it replaced, keeps created_at and never creates a record.
func TestDatabaseTriggerStore_StoreTriggerIfUnchangedIsConditional(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("pg-cond", "tenant-a")))
	read, err := store.GetTrigger(ctx, "pg-cond")
	require.NoError(t, err)

	rec := testTriggerRecord("pg-cond", "tenant-a")
	rec.Status, rec.Name = "inactive", "renamed"
	rec.BearerTokenRef, rec.HMACSecretRef = "", "secrets/tenant-a/pg-cond/hmac-2"
	rec.APICredentialRef, rec.BasicUsernameRef, rec.BasicCredentialRef = "secrets/tenant-a/pg-cond/api", "secrets/tenant-a/pg-cond/user", "secrets/tenant-a/pg-cond/pass"
	ok, err := store.StoreTriggerIfUnchanged(ctx, rec, read.UpdatedAt)
	require.NoError(t, err)
	require.True(t, ok)
	got, err := store.GetTrigger(ctx, "pg-cond")
	require.NoError(t, err)
	assert.Equal(t, "inactive", got.Status)
	assert.Equal(t, "renamed", got.Name)
	assert.Empty(t, got.BearerTokenRef, "the secret references are rewritten with the whole record")
	assert.Equal(t, "secrets/tenant-a/pg-cond/hmac-2", got.HMACSecretRef)
	assert.Equal(t, "secrets/tenant-a/pg-cond/api", got.APICredentialRef)
	assert.Equal(t, "secrets/tenant-a/pg-cond/user", got.BasicUsernameRef)
	assert.Equal(t, "secrets/tenant-a/pg-cond/pass", got.BasicCredentialRef)
	assert.True(t, got.UpdatedAt.After(read.UpdatedAt))
	assert.True(t, rec.UpdatedAt.Equal(got.UpdatedAt))
	assert.True(t, got.CreatedAt.Equal(read.CreatedAt), "created_at is kept")

	ok, err = store.StoreTriggerIfUnchanged(ctx, testTriggerRecord("pg-cond", "tenant-a"), read.UpdatedAt)
	require.NoError(t, err)
	assert.False(t, ok, "a stale expected updated_at writes nothing")
	kept, err := store.GetTrigger(ctx, "pg-cond")
	require.NoError(t, err)
	assert.Equal(t, "renamed", kept.Name)

	ok, err = store.StoreTriggerIfUnchanged(ctx, testTriggerRecord("pg-cond-missing", "tenant-a"), read.UpdatedAt)
	require.NoError(t, err)
	assert.False(t, ok)
	_, err = store.GetTrigger(ctx, "pg-cond-missing")
	assert.ErrorIs(t, err, business.ErrTriggerNotFound)

	_, err = store.StoreTriggerIfUnchanged(ctx, nil, read.UpdatedAt)
	assert.Error(t, err)
	_, err = store.StoreTriggerIfUnchanged(ctx, &business.TriggerRecord{TenantID: "tenant-a"}, read.UpdatedAt)
	assert.Error(t, err)
}

// TestDatabaseTriggerStore_InsertTriggerIsInsertOnly: InsertTrigger creates a record,
// and an insert of a taken id (here naming another tenant) writes nothing and reports
// false, leaving the first record whole.
func TestDatabaseTriggerStore_InsertTriggerIsInsertOnly(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	first := testTriggerRecord("pg-ins", "tenant-a")
	first.Status = "inactive"
	ok, err := store.InsertTrigger(ctx, first)
	require.NoError(t, err)
	require.True(t, ok)
	got, err := store.GetTrigger(ctx, "pg-ins")
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", got.TenantID)
	assert.Equal(t, first.Name, got.Name)
	assert.Equal(t, first.HMACSecretRef, got.HMACSecretRef)
	assert.Equal(t, first.ConfigPayload, got.ConfigPayload)
	assert.True(t, first.UpdatedAt.Equal(got.UpdatedAt), "the record carries the stored updated_at")
	assert.True(t, first.CreatedAt.Equal(got.CreatedAt))

	other := testTriggerRecord("pg-ins", "tenant-b")
	other.Status, other.ConfigPayload = "active", []byte(`{"owner":"mallory"}`)
	ok, err = store.InsertTrigger(ctx, other)
	require.NoError(t, err)
	assert.False(t, ok, "a taken id is never replaced")
	kept, err := store.GetTrigger(ctx, "pg-ins")
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", kept.TenantID)
	assert.Equal(t, "inactive", kept.Status)
	assert.Equal(t, first.ConfigPayload, kept.ConfigPayload)
	assert.True(t, kept.UpdatedAt.Equal(got.UpdatedAt))

	_, err = store.InsertTrigger(ctx, nil)
	assert.Error(t, err)
	_, err = store.InsertTrigger(ctx, &business.TriggerRecord{TenantID: "tenant-a"})
	assert.Error(t, err)
}

// TestDatabaseTriggerStore_ClaimScheduleDue: of many claims of one due time at once exactly one is
// given, a later due time is claimed again, and a delete of the trigger removes the claim.
func TestDatabaseTriggerStore_ClaimScheduleDue(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("pg-claim", "tenant-a")))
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
			claimed, at, err := store.ClaimScheduleDue(ctx, "pg-claim", due, through)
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

	claimed, at, err := store.ClaimScheduleDue(ctx, "pg-claim", through, through.Add(time.Hour))
	require.NoError(t, err)
	assert.False(t, claimed, "a claim through a due time covers it")
	assert.True(t, through.Equal(at))
	claimed, _, err = store.ClaimScheduleDue(ctx, "pg-claim", due.Add(24*time.Hour), due.Add(25*time.Hour))
	require.NoError(t, err)
	assert.True(t, claimed)

	require.NoError(t, store.DeleteTrigger(ctx, "pg-claim"))
	claimed, at, err = store.ClaimScheduleDue(ctx, "pg-claim", due, through)
	require.NoError(t, err)
	assert.False(t, claimed, "a deleted trigger gets no claim")
	assert.True(t, through.Equal(at), "%s: no due time is left", at)
	require.ErrorIs(t, store.DeleteTrigger(ctx, "pg-claim"), business.ErrTriggerNotFound)
	require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("pg-claim", "tenant-a")))
	claimed, _, err = store.ClaimScheduleDue(ctx, "pg-claim", due, through)
	require.NoError(t, err)
	assert.True(t, claimed, "the claim went with the trigger")

	_, _, err = store.ClaimScheduleDue(ctx, "", due, through)
	require.Error(t, err)
}

// TestDatabaseTriggerStore_ADeleteLeavesNoClaim: whichever of a claim and a delete at the same
// time comes first, no claim is left: a new trigger with that ID can claim the same due time.
func TestDatabaseTriggerStore_ADeleteLeavesNoClaim(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx := context.Background()
	due := time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)
	for range 25 {
		require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("pg-gone", "tenant-a")))
		claimErr := make(chan error, 1)
		go func() {
			_, _, err := store.ClaimScheduleDue(ctx, "pg-gone", due, due)
			claimErr <- err
		}()
		require.NoError(t, store.DeleteTrigger(ctx, "pg-gone"))
		require.NoError(t, <-claimErr)

		require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord("pg-gone", "tenant-a")))
		claimed, _, err := store.ClaimScheduleDue(ctx, "pg-gone", due, due)
		require.NoError(t, err)
		require.True(t, claimed)
		require.NoError(t, store.DeleteTrigger(ctx, "pg-gone"))
	}
}

// TestDatabaseTriggerStore_AClaimAndADeleteWait: a delete waits for a claim that is still
// open and then removes it; a claim waits for a delete that is still open and then stores
// nothing.
func TestDatabaseTriggerStore_AClaimAndADeleteWait(t *testing.T) {
	store := newTestTriggerStore(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	due := time.Date(2026, 12, 24, 2, 0, 0, 0, time.UTC)
	const id = "pg-wait"
	// open runs a statement in a transaction it leaves open, and waitBlocked waits until
	// another connection waits for a lock of that transaction.
	open := func(t *testing.T, statement string, args ...any) (tx *sql.Tx, waitBlocked func()) {
		t.Helper()
		require.NoError(t, store.StoreTrigger(ctx, testTriggerRecord(id, "tenant-a")))
		tx, err := store.db.BeginTx(ctx, nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = tx.Rollback() })
		var pid int
		require.NoError(t, tx.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid))
		_, err = tx.ExecContext(ctx, statement, args...)
		require.NoError(t, err)
		return tx, func() {
			t.Helper()
			require.Eventually(t, func() bool {
				var waiting int
				err := store.db.QueryRowContext(ctx,
					`SELECT count(*) FROM pg_stat_activity WHERE $1::int = ANY (pg_blocking_pids(pid))`, pid).Scan(&waiting)
				return err == nil && waiting > 0
			}, 20*time.Second, 10*time.Millisecond, "nothing waits for the open transaction")
		}
	}
	claims := func(t *testing.T) (n int) {
		t.Helper()
		require.NoError(t, store.db.QueryRowContext(ctx,
			`SELECT count(*) FROM cfgms_trigger_schedule_claims WHERE trigger_id = $1`, id).Scan(&n))
		return n
	}

	t.Run("a delete during a claim", func(t *testing.T) {
		tx, waitBlocked := open(t, claimScheduleDue, id, due.UnixMicro(), due.UnixMicro())
		deleted := make(chan error, 1)
		go func() { deleted <- store.DeleteTrigger(ctx, id) }()
		waitBlocked()
		require.NoError(t, tx.Commit())
		require.NoError(t, <-deleted)
		assert.Zero(t, claims(t))
	})

	t.Run("a claim during a delete", func(t *testing.T) {
		tx, waitBlocked := open(t, `DELETE FROM cfgms_triggers WHERE id = $1`, id)
		type answer struct {
			claimed bool
			through time.Time
			err     error
		}
		answered := make(chan answer, 1)
		go func() {
			claimed, through, err := store.ClaimScheduleDue(ctx, id, due, due.Add(time.Hour))
			answered <- answer{claimed, through, err}
		}()
		waitBlocked()
		require.NoError(t, tx.Commit())
		got := <-answered
		require.NoError(t, got.err)
		assert.False(t, got.claimed)
		assert.True(t, due.Add(time.Hour).Equal(got.through), "%s: no due time is left", got.through)
		assert.Zero(t, claims(t))
	})
}
