// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package service

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/tagstore"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// taggedFleet returns a node with the stewards "connected", "away" and "untagged", of which
// the first two have a tag, the tag store of the node and the path of its database.
func taggedFleet(t *testing.T) (node *ControllerService, tags *tagstore.Store, dbPath string) {
	t.Helper()
	dbPath = filepath.Join(t.TempDir(), "tags.db")
	tags, err := tagstore.NewFromDSN("file:"+dbPath, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = tags.Close() })
	ctx := ctxkeys.WithSystem(context.Background())
	require.NoError(t, tags.Initialize(ctx))

	storage := openFleetStorageAt(t, t.TempDir())
	t.Cleanup(func() { _ = storage.Close() })
	node = NewControllerServiceWithStorage(logging.NewNoopLogger(), storage)
	node.SetTagStore(tags)
	for _, id := range []string{"connected", "away", "untagged"} {
		require.NoError(t, node.RegisterStewardWithAttributes(id, "tenant-a", "addr", "active",
			map[string]string{"hostname": id}))
		storeHostDNA(t, storage, id, id)
	}
	require.NoError(t, node.ResetCapabilities(context.Background(),
		&registry.StewardConnection{StewardID: "connected", ConnectionID: "c1"}))
	for _, id := range []string{"connected", "away"} {
		require.NoError(t, tags.Set(ctx, id, []string{"env-prod"}))
	}
	return node, tags, dbPath
}

// execOnTags runs statement on the tag database at dbPath.
func execOnTags(t *testing.T, dbPath, statement string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+dbPath+"?_pragma=busy_timeout(5000)")
	require.NoError(t, err)
	defer func() { require.NoError(t, db.Close()) }()
	_, err = db.Exec(statement)
	require.NoError(t, err)
}

// assertListedTags compares the tags and the unread marks of the fleet list of node.
func assertListedTags(t *testing.T, node *ControllerService, tags map[string][]string, unread ...string) {
	t.Helper()
	marked := []string{}
	for id, steward := range listedByID(t, node) {
		assert.ElementsMatch(t, tags[id], steward.Tags, id)
		assert.False(t, steward.DNAUnread(), id)
		if steward.TagsUnread() {
			marked = append(marked, id)
		}
	}
	assert.ElementsMatch(t, unread, marked)
}

// Issue #7477: the fleet list tells a steward whose tags cannot be read from one that has
// no tags.
func TestListFleetStewards_UnreadTags(t *testing.T) {
	prod := []string{"env-prod"}

	t.Run("every entry is readable", func(t *testing.T) {
		node, _, _ := taggedFleet(t)
		assertListedTags(t, node, map[string][]string{"connected": prod, "away": prod})
	})

	t.Run("one entry cannot be decoded", func(t *testing.T) {
		for _, id := range []string{"connected", "away"} {
			node, _, dbPath := taggedFleet(t)
			execOnTags(t, dbPath, `UPDATE steward_tags SET tags = '{' WHERE steward_id = '`+id+`'`)
			known := map[string][]string{"connected": prod, "away": prod}
			delete(known, id)
			assertListedTags(t, node, known, id)
		}
	})

	t.Run("only the time of an entry cannot be decoded", func(t *testing.T) {
		node, _, dbPath := taggedFleet(t)
		execOnTags(t, dbPath, `UPDATE steward_tags SET updated_at = 'never' WHERE steward_id = 'away'`)
		assertListedTags(t, node, map[string][]string{"connected": prod, "away": prod})
	})

	t.Run("the store cannot be read", func(t *testing.T) {
		node, tags, _ := taggedFleet(t)
		require.NoError(t, tags.Close())
		assertListedTags(t, node, nil, "connected", "away", "untagged")
	})

	t.Run("the node has no tag store", func(t *testing.T) {
		node := NewControllerService(logging.NewNoopLogger())
		require.NoError(t, node.RegisterSteward("s1", "tenant-a", "addr", "active"))
		assertListedTags(t, node, nil)

		ended, cancel := context.WithCancel(context.Background())
		cancel()
		_, unread := node.fleetTags(ended, map[string]struct{}{"s1": {}})
		assert.False(t, unread, "also when the caller is gone")
	})
}
