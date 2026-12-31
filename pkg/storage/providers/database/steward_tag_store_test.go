// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package database

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// newStewardTagNodes returns two stores on two separate connection pools of one clean
// database, as two controller nodes hold them.
func newStewardTagNodes(t *testing.T) (*DatabaseStewardTagStore, *DatabaseStewardTagStore) {
	t.Helper()
	dbA := setupTestDatabase(t)
	t.Cleanup(func() { _ = dbA.Close() })
	dbB := getTestDB(t)
	t.Cleanup(func() { _ = dbB.Close() })
	nodeA, err := NewDatabaseStewardTagStore(dbA, getTestConfig())
	require.NoError(t, err)
	nodeB, err := NewDatabaseStewardTagStore(dbB, getTestConfig())
	require.NoError(t, err)
	return nodeA, nodeB
}

// TestStewardTagStore_Contract runs the shared StewardTagStore contract against PostgreSQL.
func TestStewardTagStore_Contract(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewDatabaseStewardTagStore(db, getTestConfig())
	require.NoError(t, err)
	business.StewardTagStoreContract(t, store)
}

func TestStewardTagStore_WriteOnOneNodeIsReadOnTheOther(t *testing.T) {
	nodeA, nodeB := newStewardTagNodes(t)
	ctx := context.Background()

	_, err := nodeA.UpdateStewardTags(ctx, "steward-shared",
		func([]string) ([]string, error) { return []string{"web", "prod"}, nil })
	require.NoError(t, err)

	entry, err := nodeB.GetStewardTags(ctx, "steward-shared")
	require.NoError(t, err)
	require.NotNil(t, entry)
	assert.Equal(t, []string{"web", "prod"}, entry.Tags)

	require.NoError(t, nodeB.DeleteStewardTags(ctx, "steward-shared"))
	entry, err = nodeA.GetStewardTags(ctx, "steward-shared")
	require.NoError(t, err)
	assert.Nil(t, entry)
}

func TestStewardTagStore_ConcurrentUpdatesLoseNoTag(t *testing.T) {
	nodes := [2]*DatabaseStewardTagStore{}
	nodes[0], nodes[1] = newStewardTagNodes(t)
	ctx := context.Background()

	const writers = 24
	var want []string
	errs := make([]error, writers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range writers {
		tag := fmt.Sprintf("tag-%02d", i)
		want = append(want, tag)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, errs[i] = nodes[i%2].UpdateStewardTags(ctx, "steward-busy",
				func(current []string) ([]string, error) { return append(current, tag), nil })
		}()
	}
	close(start)
	wg.Wait()

	for _, err := range errs {
		require.NoError(t, err)
	}
	entry, err := nodes[0].GetStewardTags(ctx, "steward-busy")
	require.NoError(t, err)
	require.NotNil(t, entry)
	assert.ElementsMatch(t, want, entry.Tags)
}

// TestStewardTagStore_UpdatesRacingDeletes checks that an update succeeds when another node
// removes the entry while the update is under way.
func TestStewardTagStore_UpdatesRacingDeletes(t *testing.T) {
	nodeA, nodeB := newStewardTagNodes(t)
	ctx := context.Background()

	const rounds = 300
	var updateErr, deleteErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range rounds {
			if _, updateErr = nodeA.UpdateStewardTags(ctx, "steward-churn",
				func([]string) ([]string, error) { return []string{"one"}, nil }); updateErr != nil {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range rounds {
			if deleteErr = nodeB.DeleteStewardTags(ctx, "steward-churn"); deleteErr != nil {
				return
			}
		}
	}()
	wg.Wait()

	require.NoError(t, updateErr)
	require.NoError(t, deleteErr)
}

func TestStewardTagStore_ConcurrentCarryOverOfOneSourceCarriesOnce(t *testing.T) {
	nodes := [2]*DatabaseStewardTagStore{}
	nodes[0], nodes[1] = newStewardTagNodes(t)
	ctx := context.Background()

	for round := range 10 {
		source := fmt.Sprintf("source-%d", round)
		stewardID := fmt.Sprintf("steward-%d", round)
		var carried [2]bool
		var errs [2]error
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range nodes {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				carried[i], errs[i] = nodes[i].CarryOverStewardTags(ctx, business.StewardTagCarryOver{Source: source, StewardID: stewardID},
					func(current []string, _ bool) ([]string, error) { return append(current, "old"), nil })
			}()
		}
		close(start)
		wg.Wait()

		require.NoError(t, errs[0])
		require.NoError(t, errs[1])
		assert.NotEqual(t, carried[0], carried[1], "exactly one node carries %s", source)
		entry, err := nodes[0].GetStewardTags(ctx, stewardID)
		require.NoError(t, err)
		require.NotNil(t, entry)
		assert.Equal(t, []string{"old"}, entry.Tags)
	}
}

func TestStewardTagStore_NodesCreateTheSchemaAtOnce(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	require.NoError(t, dropTableForTest(context.Background(), db, "cfgms_steward_tags"))
	require.NoError(t, dropTableForTest(context.Background(), db, "cfgms_steward_tag_carryovers"))

	const count = 6
	pools := make([]*sql.DB, count)
	for i := range pools {
		pools[i] = getTestDB(t)
		t.Cleanup(func() { _ = pools[i].Close() })
	}
	errs := make([]error, count)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range pools {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, errs[i] = NewDatabaseStewardTagStore(pools[i], getTestConfig())
		}()
	}
	close(start)
	wg.Wait()

	for _, err := range errs {
		require.NoError(t, err)
	}
}

// TestStewardTagStore_ListThatCannotBeDecoded checks a row whose JSONB value is not a list
// of strings: the listing marks it and returns the others. A read, an update and a carry-over
// of the entry are errors.
func TestStewardTagStore_ListThatCannotBeDecoded(t *testing.T) {
	db := setupTestDatabase(t)
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewDatabaseStewardTagStore(db, getTestConfig())
	require.NoError(t, err)
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	bad, good := "steward-bad-"+suffix, "steward-good-"+suffix
	t.Cleanup(func() {
		assert.NoError(t, store.DeleteStewardTags(ctx, bad))
		assert.NoError(t, store.DeleteStewardTags(ctx, good))
	})
	_, err = db.ExecContext(ctx,
		`INSERT INTO cfgms_steward_tags (steward_id, tags, changed_at) VALUES ($1, '[1]', clock_timestamp())`, bad)
	require.NoError(t, err)
	_, err = store.UpdateStewardTags(ctx, good, func([]string) ([]string, error) { return []string{"web"}, nil })
	require.NoError(t, err)

	entries, err := store.ListStewardTags(ctx, []string{bad, good})
	require.NoError(t, err)
	require.Len(t, entries, 2)
	assert.True(t, entries[bad].Unreadable)
	assert.Empty(t, entries[bad].Tags)
	assert.False(t, entries[good].Unreadable)
	assert.Equal(t, []string{"web"}, entries[good].Tags)

	requireBadListRefused(t, store, bad, "source-bad-"+suffix)
}

func requireBadListRefused(t *testing.T, store *DatabaseStewardTagStore, bad, source string) {
	t.Helper()
	ctx := context.Background()
	replace := func([]string) ([]string, error) { return []string{"new"}, nil }

	entry, err := store.GetStewardTags(ctx, bad)
	assert.ErrorContains(t, err, "decode steward tags")
	assert.Nil(t, entry)

	_, err = store.UpdateStewardTags(ctx, bad, replace)
	assert.ErrorContains(t, err, "decode steward tags")

	carried, err := store.CarryOverStewardTags(ctx, business.StewardTagCarryOver{Source: source, StewardID: bad},
		func([]string, bool) ([]string, error) { return []string{"new"}, nil })
	assert.ErrorContains(t, err, "decode steward tags")
	assert.False(t, carried)

	done, err := store.CarriedOverStewardTagSources(ctx, []string{source})
	require.NoError(t, err)
	assert.Empty(t, done, "a failed carry-over does not record its source")
}

func TestStewardTagStore_ClosedPoolIsAnError(t *testing.T) {
	db := getTestDB(t)
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewDatabaseStewardTagStore(db, getTestConfig())
	require.NoError(t, err)
	require.NoError(t, db.Close())
	ctx := context.Background()

	_, err = store.GetStewardTags(ctx, "steward-closed")
	assert.Error(t, err, "get")
	_, err = store.ListStewardTags(ctx, []string{"steward-closed"})
	assert.Error(t, err, "list")
	_, err = store.UpdateStewardTags(ctx, "steward-closed",
		func(current []string) ([]string, error) { return current, nil })
	assert.Error(t, err, "update")
	assert.Error(t, store.DeleteStewardTags(ctx, "steward-closed"), "delete")
	_, err = store.CarryOverStewardTags(ctx, business.StewardTagCarryOver{Source: "source-closed", StewardID: "steward-closed"},
		func(current []string, _ bool) ([]string, error) { return current, nil })
	assert.Error(t, err, "carry over")
	_, err = store.CarriedOverStewardTagSources(ctx, []string{"source-closed"})
	assert.Error(t, err, "carried-over sources")
}
