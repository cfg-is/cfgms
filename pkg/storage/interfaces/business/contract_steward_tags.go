// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package business

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// StewardTagStoreContract verifies the behaviour every StewardTagStore must have: entries,
// listing, deletion, atomic updates and the once-per-source carry-over. Steward IDs and
// sources are unique per call, so the store need not be empty.
func StewardTagStoreContract(t *testing.T, store StewardTagStore) {
	t.Helper()
	ctx := context.Background()
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	id := func(name string) string { return "steward-" + name + "-" + suffix }

	// set returns a change that replaces the tags with tags.
	set := func(tags ...string) func([]string) ([]string, error) {
		return func([]string) ([]string, error) { return tags, nil }
	}
	// add returns a change that appends tag to the current tags.
	add := func(tag string) func([]string) ([]string, error) {
		return func(current []string) ([]string, error) { return append(current, tag), nil }
	}
	update := func(t *testing.T, stewardID string, change func([]string) ([]string, error)) []string {
		t.Helper()
		stored, err := store.UpdateStewardTags(ctx, stewardID, change)
		require.NoError(t, err)
		return stored
	}
	get := func(t *testing.T, stewardID string) *StewardTagEntry {
		t.Helper()
		entry, err := store.GetStewardTags(ctx, stewardID)
		require.NoError(t, err)
		return entry
	}
	// merging is change as a merge that takes no account of whether the entry exists.
	merging := func(change func([]string) ([]string, error)) func([]string, bool) ([]string, error) {
		return func(current []string, _ bool) ([]string, error) { return change(current) }
	}
	carry := func(t *testing.T, source, stewardID string, change func([]string) ([]string, error)) bool {
		t.Helper()
		carried, err := store.CarryOverStewardTags(ctx, StewardTagCarryOver{Source: source, StewardID: stewardID}, merging(change))
		require.NoError(t, err)
		return carried
	}

	t.Run("absent entry is nil", func(t *testing.T) {
		assert.Nil(t, get(t, id("absent")))
	})

	t.Run("set and read keep the order", func(t *testing.T) {
		var seen []string
		stored := update(t, id("order"), func(current []string) ([]string, error) {
			seen = current
			return []string{"zulu", "alpha", "mike"}, nil
		})
		assert.NotNil(t, seen, "current is never nil")
		assert.Empty(t, seen)
		assert.Equal(t, []string{"zulu", "alpha", "mike"}, stored)

		entry := get(t, id("order"))
		require.NotNil(t, entry)
		assert.Equal(t, id("order"), entry.StewardID)
		assert.Equal(t, []string{"zulu", "alpha", "mike"}, entry.Tags)
		assert.False(t, entry.ChangedAt.IsZero())

		stored = update(t, id("order"), add("bravo"))
		assert.Equal(t, []string{"zulu", "alpha", "mike", "bravo"}, stored)
		assert.Equal(t, stored, get(t, id("order")).Tags)
	})

	t.Run("empty list keeps the entry", func(t *testing.T) {
		update(t, id("empty"), set("one"))
		stored := update(t, id("empty"), set())
		assert.NotNil(t, stored)
		assert.Empty(t, stored)

		entry := get(t, id("empty"))
		require.NotNil(t, entry)
		assert.NotNil(t, entry.Tags)
		assert.Empty(t, entry.Tags)
	})

	t.Run("changed_at moves with each write", func(t *testing.T) {
		update(t, id("changed"), set("one"))
		first := get(t, id("changed")).ChangedAt
		time.Sleep(5 * time.Millisecond)
		update(t, id("changed"), set("two"))
		assert.True(t, get(t, id("changed")).ChangedAt.After(first))
	})

	t.Run("list by IDs", func(t *testing.T) {
		ids := make([]string, 0, 1205)
		for i := range 1200 {
			ids = append(ids, id(fmt.Sprintf("list-%d", i)))
		}
		for _, stewardID := range []string{ids[0], ids[600], ids[1199]} {
			update(t, stewardID, set("b", "a"))
		}
		update(t, id("list-emptied"), set())
		update(t, id("list-not-asked"), set("x"))
		ids = append(ids, id("list-emptied"), id("list-unknown"))

		got, err := store.ListStewardTags(ctx, ids)
		require.NoError(t, err)
		require.Len(t, got, 4)
		for _, stewardID := range []string{ids[0], ids[600], ids[1199]} {
			assert.Equal(t, stewardID, got[stewardID].StewardID)
			assert.Equal(t, []string{"b", "a"}, got[stewardID].Tags)
			assert.False(t, got[stewardID].ChangedAt.IsZero())
		}
		assert.NotNil(t, got[id("list-emptied")].Tags)
		assert.Empty(t, got[id("list-emptied")].Tags)

		for _, none := range [][]string{nil, {}} {
			got, err := store.ListStewardTags(ctx, none)
			require.NoError(t, err)
			assert.NotNil(t, got)
			assert.Empty(t, got)
		}
	})

	t.Run("delete is idempotent", func(t *testing.T) {
		update(t, id("delete"), set("one"))
		update(t, id("delete-other"), set("two"))
		require.NoError(t, store.DeleteStewardTags(ctx, id("delete")))
		assert.Nil(t, get(t, id("delete")))
		require.NoError(t, store.DeleteStewardTags(ctx, id("delete")))
		require.NoError(t, store.DeleteStewardTags(ctx, id("never-there")))
		assert.NotNil(t, get(t, id("delete-other")))
	})

	t.Run("change error leaves no trace", func(t *testing.T) {
		refused := errors.New("refused")
		fail := func([]string) ([]string, error) { return []string{"lost"}, refused }

		_, err := store.UpdateStewardTags(ctx, id("fail-absent"), fail)
		require.ErrorIs(t, err, refused)
		assert.Nil(t, get(t, id("fail-absent")))

		update(t, id("fail-existing"), set("kept"))
		before := get(t, id("fail-existing"))
		_, err = store.UpdateStewardTags(ctx, id("fail-existing"), fail)
		require.ErrorIs(t, err, refused)
		assert.Equal(t, before, get(t, id("fail-existing")))
	})

	t.Run("carry over happens once for each source", func(t *testing.T) {
		source := "source-once-" + suffix
		assert.True(t, carry(t, source, id("carry"), add("old")))
		assert.Equal(t, []string{"old"}, get(t, id("carry")).Tags)

		update(t, id("carry"), set())
		called := false
		assert.False(t, carry(t, source, id("carry"), func(current []string) ([]string, error) {
			called = true
			return append(current, "old"), nil
		}))
		assert.False(t, called, "merge is not called for a carried source")
		assert.Empty(t, get(t, id("carry")).Tags, "a removed tag stays removed")

		require.NoError(t, store.DeleteStewardTags(ctx, id("carry")))
		assert.False(t, carry(t, source, id("carry"), add("old")))
		assert.Nil(t, get(t, id("carry")))
	})

	t.Run("another source for the same steward merges", func(t *testing.T) {
		update(t, id("merge"), set("kept"))
		assert.True(t, carry(t, "source-merge-a-"+suffix, id("merge"), add("first")))
		assert.True(t, carry(t, "source-merge-b-"+suffix, id("merge"), add("second")))
		assert.Equal(t, []string{"kept", "first", "second"}, get(t, id("merge")).Tags)
	})

	t.Run("merge learns whether the entry exists", func(t *testing.T) {
		seen := func(t *testing.T, source, stewardID string) (current []string, exists bool) {
			t.Helper()
			carried, err := store.CarryOverStewardTags(ctx, StewardTagCarryOver{Source: source, StewardID: stewardID},
				func(tags []string, found bool) ([]string, error) {
					current, exists = tags, found
					return tags, nil
				})
			require.NoError(t, err)
			require.True(t, carried)
			return current, exists
		}

		current, exists := seen(t, "source-exists-absent-"+suffix, id("exists-absent"))
		assert.False(t, exists)
		assert.NotNil(t, current)
		assert.Empty(t, current)

		update(t, id("exists-emptied"), set("one"))
		update(t, id("exists-emptied"), set())
		current, exists = seen(t, "source-exists-emptied-"+suffix, id("exists-emptied"))
		assert.True(t, exists, "an entry whose tags were all removed exists")
		assert.Empty(t, current)

		update(t, id("exists-tagged"), set("one"))
		current, exists = seen(t, "source-exists-tagged-"+suffix, id("exists-tagged"))
		assert.True(t, exists)
		assert.Equal(t, []string{"one"}, current)

		update(t, id("exists-deleted"), set("one"))
		require.NoError(t, store.DeleteStewardTags(ctx, id("exists-deleted")))
		_, exists = seen(t, "source-exists-deleted-"+suffix, id("exists-deleted"))
		assert.False(t, exists)
	})

	// carryAt carries over an entry that the replaced store changed at changedAt, and returns
	// the time of the stored entry.
	carryAt := func(t *testing.T, source, stewardID string, changedAt time.Time, change func([]string) ([]string, error)) time.Time {
		t.Helper()
		entry := StewardTagCarryOver{Source: source + "-" + suffix, StewardID: stewardID, ChangedAt: changedAt}
		carried, err := store.CarryOverStewardTags(ctx, entry, merging(change))
		require.NoError(t, err)
		require.True(t, carried)
		return get(t, stewardID).ChangedAt
	}
	unchanged := func(current []string) ([]string, error) { return current, nil }
	// past has microsecond precision, which every store keeps.
	past := time.Date(2020, 1, 2, 3, 4, 5, 123456000, time.UTC)

	t.Run("a new carried entry gets the given time", func(t *testing.T) {
		got := carryAt(t, "source-time-given", id("time-given"), past, add("one"))
		assert.True(t, got.Equal(past), "got %s", got)
	})

	t.Run("a new carried entry without a time gets a recent one", func(t *testing.T) {
		got := carryAt(t, "source-time-zero", id("time-zero"), time.Time{}, add("one"))
		assert.WithinDuration(t, time.Now(), got, time.Minute)
	})

	t.Run("a carry-over moves the time only when the list changes", func(t *testing.T) {
		stewardID := id("time-merge")
		first := carryAt(t, "source-time-first", stewardID, past, add("one"))

		kept := carryAt(t, "source-time-kept", stewardID, past.Add(-time.Hour), unchanged)
		assert.True(t, kept.Equal(first), "got %s", kept)

		moved := carryAt(t, "source-time-moved", stewardID, past.Add(-time.Hour), add("two"))
		assert.True(t, moved.After(first), "got %s", moved)
	})

	t.Run("carried-over sources", func(t *testing.T) {
		done := "source-listed-" + suffix
		other := "source-listed-other-" + suffix
		failed := "source-listed-failed-" + suffix
		assert.True(t, carry(t, done, id("listed"), add("one")))
		assert.True(t, carry(t, other, id("listed"), add("two")))
		_, err := store.CarryOverStewardTags(ctx, StewardTagCarryOver{Source: failed, StewardID: id("listed")},
			func([]string, bool) ([]string, error) { return nil, errors.New("refused") })
		require.Error(t, err)

		got, err := store.CarriedOverStewardTagSources(ctx, []string{done, failed, "source-never-" + suffix})
		require.NoError(t, err)
		assert.Equal(t, map[string]bool{done: true}, got)

		for _, none := range [][]string{nil, {}} {
			got, err := store.CarriedOverStewardTagSources(ctx, none)
			require.NoError(t, err)
			assert.NotNil(t, got)
			assert.Empty(t, got)
		}
	})

	t.Run("failed change does not record the source", func(t *testing.T) {
		source := "source-fail-" + suffix
		refused := errors.New("refused")
		carried, err := store.CarryOverStewardTags(ctx, StewardTagCarryOver{Source: source, StewardID: id("carry-fail")},
			func([]string, bool) ([]string, error) { return nil, refused })
		require.ErrorIs(t, err, refused)
		assert.False(t, carried)
		assert.Nil(t, get(t, id("carry-fail")))

		assert.True(t, carry(t, source, id("carry-fail"), add("old")))
		assert.Equal(t, []string{"old"}, get(t, id("carry-fail")).Tags)
	})
}
