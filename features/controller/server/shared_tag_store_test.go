// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// Tests of tagstore.NewShared on real PostgreSQL. They are here because the CI job of the
// tagstore package has no database.
package server

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/tagstore"
	"github.com/cfgis/cfgms/pkg/logging"
)

func TestSharedTagStore(t *testing.T) {
	ctx := context.Background()
	sm := clusterStorageManagerOrSkip(t)
	store := tagstore.NewShared(sm.GetStewardTagStore(), logging.NewNoopLogger())
	require.NoError(t, store.Initialize(ctx))
	id := uniqueStewardID(t, sm, "shared")
	other := uniqueStewardID(t, sm, "shared-other")

	got, err := store.Get(ctx, id)
	require.NoError(t, err)
	assert.NotNil(t, got)
	assert.Empty(t, got)

	before := time.Now().Add(-time.Minute)
	require.NoError(t, store.Set(ctx, id, []string{"zulu", "alpha"}))

	assert.ErrorIs(t, store.Set(ctx, id, []string{"Not-Valid"}), tagstore.ErrInvalidTag)
	assert.ErrorContains(t, store.Set(ctx, id, []string{"twice", "twice"}), "duplicate tag")
	_, err = store.Update(ctx, id, func([]string) ([]string, error) { return []string{"Not-Valid"}, nil })
	assert.ErrorIs(t, err, tagstore.ErrInvalidTag)
	_, err = store.Update(ctx, id, func([]string) ([]string, error) { return []string{"twice", "twice"}, nil })
	assert.ErrorContains(t, err, "duplicate tag")
	refused := errors.New("refused")
	_, err = store.Update(ctx, id, func([]string) ([]string, error) { return nil, refused })
	assert.ErrorIs(t, err, refused)

	got, err = store.Get(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, []string{"zulu", "alpha"}, got, "a refused write stores nothing")

	updated, err := store.Update(ctx, other, func(current []string) ([]string, error) { return append(current, "one"), nil })
	require.NoError(t, err)
	assert.Equal(t, []string{"one"}, updated)

	tagged, err := store.TaggedFor(ctx, []string{id, "no-such-steward"})
	require.NoError(t, err)
	require.Len(t, tagged, 1)
	assert.Equal(t, []string{"zulu", "alpha"}, tagged[id].Tags)
	assert.False(t, tagged[id].Unreadable)
	assert.True(t, tagged[id].ChangedAt.After(before))

	require.NoError(t, store.Delete(ctx, id))
	require.NoError(t, store.Delete(ctx, id))
	tagged, err = store.TaggedFor(ctx, []string{id})
	require.NoError(t, err)
	assert.Empty(t, tagged)

	require.NoError(t, store.Close())
	got, err = store.Get(ctx, other)
	require.NoError(t, err, "Close of a shared store leaves the pool of the storage manager open")
	assert.Equal(t, []string{"one"}, got)
}

// A carry-over goes from a SQLite store to a shared one only.
func TestSharedTagStore_CarryOverNeedsASQLiteSource(t *testing.T) {
	sm := clusterStorageManagerOrSkip(t)
	store := tagstore.NewShared(sm.GetStewardTagStore(), logging.NewNoopLogger())
	assert.Error(t, store.CarryOverFrom(context.Background(), store))
}

// An invalid tag gets the same error from a shared store as from a SQLite store.
func TestSharedTagStore_InvalidTagErrorIsTheSQLiteOne(t *testing.T) {
	ctx := context.Background()
	sm := clusterStorageManagerOrSkip(t)
	shared := tagstore.NewShared(sm.GetStewardTagStore(), logging.NewNoopLogger())
	local, err := tagstore.NewFromDSN(filepath.Join(t.TempDir(), "tags.db"), logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = local.Close() })
	require.NoError(t, local.Initialize(ctx))
	id := uniqueStewardID(t, sm, "invalid")
	invalid := []string{"Not-Valid"}
	change := func([]string) ([]string, error) { return invalid, nil }

	want := local.Set(ctx, id, invalid)
	require.ErrorIs(t, want, tagstore.ErrInvalidTag)
	setErr := shared.Set(ctx, id, invalid)
	require.ErrorIs(t, setErr, tagstore.ErrInvalidTag)
	assert.Equal(t, want.Error(), setErr.Error())

	_, want = local.Update(ctx, id, change)
	require.ErrorIs(t, want, tagstore.ErrInvalidTag)
	_, updateErr := shared.Update(ctx, id, change)
	require.ErrorIs(t, updateErr, tagstore.ErrInvalidTag)
	assert.Equal(t, want.Error(), updateErr.Error())
}

func TestSharedTagStore_TaggedForMarksARowThatCannotBeDecoded(t *testing.T) {
	ctx := context.Background()
	sm := clusterStorageManagerOrSkip(t)
	store := tagstore.NewShared(sm.GetStewardTagStore(), logging.NewNoopLogger())
	bad, good := uniqueStewardID(t, sm, "bad-row"), uniqueStewardID(t, sm, "good-row")
	execSharedTagSQL(t, `INSERT INTO cfgms_steward_tags (steward_id, tags, changed_at)
		VALUES ($1, '[1]', clock_timestamp())`, bad)
	require.NoError(t, store.Set(ctx, good, []string{"web"}))

	tagged, err := store.TaggedFor(ctx, []string{bad, good})
	require.NoError(t, err)
	require.Len(t, tagged, 2)
	assert.Equal(t, tagstore.Tagged{Unreadable: true}, tagged[bad])
	assert.Equal(t, []string{"web"}, tagged[good].Tags)
	assert.False(t, tagged[good].Unreadable)
}
