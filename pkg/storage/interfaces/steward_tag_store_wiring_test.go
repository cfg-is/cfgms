// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

// CreateClusterStorageManager's StewardTagStoreCreator branch against the database
// provider (Issue #7477).
package interfaces_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces"
)

// TestCreateClusterStorageManager_StewardTagStore checks that two cluster storage
// managers over one database share steward tags, as two controller nodes do.
func TestCreateClusterStorageManager_StewardTagStore(t *testing.T) {
	dsn := skipIfNoPostgres(t)

	nodeA, err := interfaces.CreateClusterStorageManager(dsn, testSessionHMACKey(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = nodeA.Close() })
	nodeB, err := interfaces.CreateClusterStorageManager(dsn, testSessionHMACKey(), nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = nodeB.Close() })
	require.NotNil(t, nodeA.GetStewardTagStore())
	require.NotNil(t, nodeB.GetStewardTagStore())

	ctx := context.Background()
	stewardID := fmt.Sprintf("steward-wiring-%d", time.Now().UnixNano())
	t.Cleanup(func() { assert.NoError(t, nodeA.GetStewardTagStore().DeleteStewardTags(ctx, stewardID)) })

	_, err = nodeA.GetStewardTagStore().UpdateStewardTags(ctx, stewardID,
		func([]string) ([]string, error) { return []string{"prod"}, nil })
	require.NoError(t, err)
	entry, err := nodeB.GetStewardTagStore().GetStewardTags(ctx, stewardID)
	require.NoError(t, err)
	require.NotNil(t, entry)
	assert.Equal(t, []string{"prod"}, entry.Tags)
}
