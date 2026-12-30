// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package tagstore_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/tagstore"
	"github.com/cfgis/cfgms/pkg/logging"
)

func newTestStore(t *testing.T) *tagstore.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "tags_test.db")
	store, err := tagstore.NewFromDSN("file:"+dbPath, logging.NewNoopLogger())
	require.NoError(t, err)
	require.NoError(t, store.Initialize(context.Background()))
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func TestStore_SetAndGet(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	require.NoError(t, store.Set(ctx, "steward-1", []string{"env-prod", "region-us"}))

	tags, err := store.Get(ctx, "steward-1")
	require.NoError(t, err)
	assert.Equal(t, []string{"env-prod", "region-us"}, tags)
}

func TestStore_Get_NotFound(t *testing.T) {
	store := newTestStore(t)
	tags, err := store.Get(context.Background(), "no-such-steward")
	require.NoError(t, err)
	assert.Empty(t, tags)
}

func TestStore_Set_ReplacesExisting(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	require.NoError(t, store.Set(ctx, "steward-1", []string{"tag-a", "tag-b"}))
	require.NoError(t, store.Set(ctx, "steward-1", []string{"tag-c"}))

	tags, err := store.Get(ctx, "steward-1")
	require.NoError(t, err)
	assert.Equal(t, []string{"tag-c"}, tags)
}

func TestStore_Set_EmptySlice_ClearsTags(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	require.NoError(t, store.Set(ctx, "steward-1", []string{"env-prod"}))
	require.NoError(t, store.Set(ctx, "steward-1", []string{}))

	tags, err := store.Get(ctx, "steward-1")
	require.NoError(t, err)
	assert.Empty(t, tags)
}

func TestStore_Delete(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	require.NoError(t, store.Set(ctx, "steward-1", []string{"env-prod"}))
	require.NoError(t, store.Delete(ctx, "steward-1"))

	tags, err := store.Get(ctx, "steward-1")
	require.NoError(t, err)
	assert.Empty(t, tags)
}

func TestStore_Delete_Idempotent(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	// Deleting a non-existent entry must not error.
	assert.NoError(t, store.Delete(ctx, "no-such-steward"))
}

func TestStore_GetAll(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	require.NoError(t, store.Set(ctx, "steward-a", []string{"env-prod", "region-us"}))
	require.NoError(t, store.Set(ctx, "steward-b", []string{"env-staging"}))

	all, err := store.GetAll(ctx)
	require.NoError(t, err)
	require.Len(t, all, 2)
	assert.Equal(t, []string{"env-prod", "region-us"}, all["steward-a"])
	assert.Equal(t, []string{"env-staging"}, all["steward-b"])
}

func TestStore_GetAll_Empty(t *testing.T) {
	store := newTestStore(t)
	all, err := store.GetAll(context.Background())
	require.NoError(t, err)
	assert.Empty(t, all)
}

func TestStore_TagsFor(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	require.NoError(t, store.Set(ctx, "steward-1", []string{"env-prod"}))

	tags := store.TagsFor("steward-1")
	assert.Equal(t, []string{"env-prod"}, tags)
}

func TestStore_TagsFor_NotFound(t *testing.T) {
	store := newTestStore(t)
	tags := store.TagsFor("no-such-steward")
	assert.Empty(t, tags)
}

func TestStore_Set_InvalidTag_Rejected(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	cases := []struct {
		name string
		tag  string
	}{
		{"uppercase", "Env-Prod"},
		{"starts-with-hyphen", "-env"},
		{"contains-underscore", "env_prod"},
		{"contains-space", "env prod"},
		{"empty-string", ""},
		{"too-long-65-chars", "a" + string(make([]byte, 64))},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := store.Set(ctx, "steward-1", []string{tc.tag})
			assert.ErrorIs(t, err, tagstore.ErrInvalidTag, "tag %q should be rejected", tc.tag)
		})
	}
}

func TestStore_Set_ValidTagBoundaries(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	// single lowercase letter — minimum valid tag
	require.NoError(t, store.Set(ctx, "steward-1", []string{"a"}))
	// single digit
	require.NoError(t, store.Set(ctx, "steward-1", []string{"0"}))
	// 64-char tag (max allowed)
	longTag := "a" + string(make([]rune, 63))
	for i := range longTag {
		longTag = longTag[:i] + "a" + longTag[i+1:]
	}
	require.NoError(t, store.Set(ctx, "steward-1", []string{longTag[:64]}))
	// hyphen in middle
	require.NoError(t, store.Set(ctx, "steward-1", []string{"env-prod"}))
	// ends with digit
	require.NoError(t, store.Set(ctx, "steward-1", []string{"zone1"}))
}

func TestStore_Set_DuplicateTag_Rejected(t *testing.T) {
	store := newTestStore(t)
	err := store.Set(context.Background(), "steward-1", []string{"env-prod", "env-prod"})
	assert.Error(t, err, "duplicate tags must be rejected")
}

func TestStore_Initialize_Idempotent(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()
	// Initialize was already called in newTestStore; calling again must not error.
	assert.NoError(t, store.Initialize(ctx))
	assert.NoError(t, store.Initialize(ctx))
}

// TestStore_DurabilityAcrossRestart is the [REQUIRED TEST] from Issue #2542:
// tags must survive a modeled controller restart (close + new store instance over same DSN).
func TestStore_DurabilityAcrossRestart(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "tags_persist.db")
	dsn := "file:" + dbPath
	ctx := context.Background()

	// First "controller instance": write tags and close.
	store1, err := tagstore.NewFromDSN(dsn, logging.NewNoopLogger())
	require.NoError(t, err)
	require.NoError(t, store1.Initialize(ctx))

	require.NoError(t, store1.Set(ctx, "steward-persist", []string{"env-prod", "region-eu"}))
	require.NoError(t, store1.Set(ctx, "steward-other", []string{"env-staging"}))
	require.NoError(t, store1.Close())

	// Second "controller instance": reopen and verify tags survived.
	store2, err := tagstore.NewFromDSN(dsn, logging.NewNoopLogger())
	require.NoError(t, err)
	require.NoError(t, store2.Initialize(ctx))
	defer func() { _ = store2.Close() }()

	tags, err := store2.Get(ctx, "steward-persist")
	require.NoError(t, err, "tags must survive a controller restart (SQLite durability)")
	assert.Equal(t, []string{"env-prod", "region-eu"}, tags)

	all, err := store2.GetAll(ctx)
	require.NoError(t, err)
	require.Len(t, all, 2)
	assert.Equal(t, []string{"env-prod", "region-eu"}, all["steward-persist"])
	assert.Equal(t, []string{"env-staging"}, all["steward-other"])

	// TagsFor must also return durable results.
	assert.Equal(t, []string{"env-prod", "region-eu"}, store2.TagsFor("steward-persist"))
}

// ---- Update tests -----------------------------------------------------------

func TestStore_Update_Basic(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	require.NoError(t, store.Set(ctx, "s1", []string{"prod"}))

	result, err := store.Update(ctx, "s1", func(current []string) ([]string, error) {
		return append(current, "web"), nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"prod", "web"}, result)

	stored, err := store.Get(ctx, "s1")
	require.NoError(t, err)
	assert.Equal(t, []string{"prod", "web"}, stored)
}

func TestStore_Update_EmptyBaseline(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	result, err := store.Update(ctx, "new-steward", func(current []string) ([]string, error) {
		assert.Empty(t, current, "fn must receive empty slice for unknown steward")
		return []string{"prod"}, nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"prod"}, result)
}

func TestStore_Update_FnError_DoesNotWrite(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	require.NoError(t, store.Set(ctx, "s1", []string{"prod"}))

	fnErr := errors.New("fn rejected update")
	_, err := store.Update(ctx, "s1", func(_ []string) ([]string, error) {
		return nil, fnErr
	})
	require.ErrorIs(t, err, fnErr)

	// Original tags must be unchanged.
	stored, err := store.Get(ctx, "s1")
	require.NoError(t, err)
	assert.Equal(t, []string{"prod"}, stored)
}

func TestStore_Update_InvalidTagRejected(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	require.NoError(t, store.Set(ctx, "s1", []string{"prod"}))

	_, err := store.Update(ctx, "s1", func(current []string) ([]string, error) {
		return append(current, "INVALID-UPPERCASE"), nil
	})
	require.ErrorIs(t, err, tagstore.ErrInvalidTag)

	stored, err := store.Get(ctx, "s1")
	require.NoError(t, err)
	assert.Equal(t, []string{"prod"}, stored, "store must not be modified on invalid tag")
}

// TestStore_Update_Concurrent verifies that concurrent updates are serialised and
// no tag writes are lost (the read-modify-write race is absent).
func TestStore_Update_Concurrent(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	const goroutines = 20
	var wg sync.WaitGroup
	wg.Add(goroutines)

	// Each goroutine appends a unique tag. After all complete, all tags must be present.
	for i := range goroutines {
		tag := "tag" + string(rune('a'+i)) // tag-a … tag-t (20 tags)
		go func() {
			defer wg.Done()
			_, err := store.Update(ctx, "concurrent-steward", func(current []string) ([]string, error) {
				for _, t := range current {
					if t == tag {
						return current, nil // already present
					}
				}
				return append(current, tag), nil
			})
			assert.NoError(t, err)
		}()
	}
	wg.Wait()

	tags, err := store.Get(ctx, "concurrent-steward")
	require.NoError(t, err)
	assert.Len(t, tags, goroutines, "all %d concurrent updates must be preserved", goroutines)
}

// TestStore_MultiSteward verifies that Set/Get/Delete are correctly scoped to steward IDs.
func TestStore_MultiSteward(t *testing.T) {
	store := newTestStore(t)
	ctx := context.Background()

	require.NoError(t, store.Set(ctx, "steward-a", []string{"role-web"}))
	require.NoError(t, store.Set(ctx, "steward-b", []string{"role-db"}))

	// Deleting steward-a must not affect steward-b.
	require.NoError(t, store.Delete(ctx, "steward-a"))

	tagsA, err := store.Get(ctx, "steward-a")
	require.NoError(t, err)
	assert.Empty(t, tagsA)

	tagsB, err := store.Get(ctx, "steward-b")
	require.NoError(t, err)
	assert.Equal(t, []string{"role-db"}, tagsB)
}

func TestStore_WriteWaitsForWriteLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	path := filepath.Join(t.TempDir(), "tags_lock.db")
	store, err := tagstore.NewFromDSN("file:"+path, logging.NewNoopLogger())
	require.NoError(t, err)
	defer func() { _ = store.Close() }()
	require.NoError(t, store.Initialize(ctx))

	other, err := sql.Open("sqlite", "file:"+path)
	require.NoError(t, err)
	defer func() { _ = other.Close() }()
	holder, err := other.Conn(ctx)
	require.NoError(t, err)
	defer func() { _ = holder.Close() }()
	_, err = holder.ExecContext(ctx, "BEGIN IMMEDIATE")
	require.NoError(t, err)
	locked := true
	defer func() {
		if locked {
			_, _ = holder.ExecContext(context.Background(), "ROLLBACK")
		}
	}()

	const writers = 8
	ids := make([]string, writers)
	errs := make([]error, writers)
	returned := make([]time.Time, writers)
	var started, finished sync.WaitGroup
	started.Add(writers)
	finished.Add(writers)
	for i := range writers {
		ids[i] = fmt.Sprintf("steward-lock-%d", i)
		go func() {
			defer finished.Done()
			started.Done()
			errs[i] = store.Set(ctx, ids[i], []string{"env-prod"})
			returned[i] = time.Now()
		}()
	}
	waitOrFatal(t, ctx, &started, "writers did not start within the deadline")
	time.Sleep(200 * time.Millisecond)
	released := time.Now()
	_, err = holder.ExecContext(ctx, "ROLLBACK")
	locked = err != nil
	require.NoError(t, err)
	waitOrFatal(t, ctx, &finished, "writers did not finish within the deadline")

	for i := range writers {
		assert.NoError(t, errs[i], "writer %d", i)
		assert.False(t, returned[i].Before(released), "writer %d returned before the lock was released", i)
	}
	all, err := store.GetAll(ctx)
	require.NoError(t, err)
	got := make([]string, 0, len(all))
	for id := range all {
		got = append(got, id)
	}
	assert.ElementsMatch(t, ids, got)
}

func waitOrFatal(t *testing.T, ctx context.Context, wg *sync.WaitGroup, msg string) {
	t.Helper()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal(msg)
	}
}

func TestStore_TaggedFor(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "tags.db")
	store, err := tagstore.NewFromDSN("file:"+dbPath, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	ctx := context.Background()
	require.NoError(t, store.Initialize(ctx))

	before := time.Now()
	ids := make([]string, 0, 2500)
	for i := range 2500 {
		ids = append(ids, fmt.Sprintf("steward-%04d", i))
	}
	for _, id := range []string{ids[0], ids[1200], ids[2499], ids[7]} {
		require.NoError(t, store.Set(ctx, id, []string{"env-prod"}))
	}
	require.NoError(t, store.Set(ctx, ids[7], nil))
	require.NoError(t, store.Set(ctx, "not-asked", []string{"env-prod"}))

	tagged, err := store.TaggedFor(ctx, ids)
	require.NoError(t, err)
	require.Len(t, tagged, 4)
	assert.Equal(t, []string{"env-prod"}, tagged[ids[1200]].Tags)
	assert.Empty(t, tagged[ids[7]].Tags)
	for id, entry := range tagged {
		assert.False(t, entry.ChangedAt.Before(before), id)
		assert.False(t, entry.ChangedAt.After(time.Now()), id)
	}

	first := tagged[ids[0]].ChangedAt
	require.NoError(t, store.Set(ctx, ids[0], []string{"env-test"}))
	tagged, err = store.TaggedFor(ctx, ids[:1])
	require.NoError(t, err)
	assert.True(t, tagged[ids[0]].ChangedAt.After(first))

	db, err := sql.Open("sqlite", "file:"+dbPath)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	_, err = db.Exec(`UPDATE steward_tags SET tags = '{' WHERE steward_id = ?`, ids[0])
	require.NoError(t, err)
	_, err = db.Exec(`UPDATE steward_tags SET updated_at = 'never' WHERE steward_id = ?`, ids[1200])
	require.NoError(t, err)
	tagged, err = store.TaggedFor(ctx, ids)
	require.NoError(t, err)
	assert.Equal(t, tagstore.Tagged{Unreadable: true}, tagged[ids[0]])
	assert.Equal(t, tagstore.Tagged{Unreadable: true}, tagged[ids[1200]])
	assert.Equal(t, []string{"env-prod"}, tagged[ids[2499]].Tags)

	none, err := store.TaggedFor(ctx, nil)
	require.NoError(t, err)
	assert.Empty(t, none)

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	_, err = store.TaggedFor(cancelled, ids)
	assert.ErrorIs(t, err, context.Canceled)
}
