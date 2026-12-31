// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
)

// Issue #6672: on the single-node path the durable session-token store is built
// on the business stores' already-initialized SQLite handle, so the file is
// opened and its schema initialized once. The storage manager owns the shared
// handle and closes it exactly once.

func sharedHandleTestSession(id string) *session.Session {
	now := time.Now().UTC().Truncate(time.Second)
	return &session.Session{
		ID:                id,
		ConnectionName:    "conn-6672",
		PrincipalID:       "admin-6672",
		TenantID:          "root",
		IssuedAt:          now,
		LastActivity:      now,
		AbsoluteExpiresAt: now.Add(time.Hour),
	}
}

// TestInitializeSessionStore_UsesStorageManagerStore covers choice (c): a
// storage manager that supplies a session-token store is used as is.
func TestInitializeSessionStore_UsesStorageManagerStore(t *testing.T) {
	t.Parallel()
	cfg := servernewCharConfig(t)
	sm, err := interfaces.CreateOSSStorageManager(cfg.Storage.FlatfileRoot, cfg.Storage.SQLitePath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sm.Close() })
	require.NotNil(t, sm.GetSessionTokenStore(), "the OSS bundle must supply a session-token store")

	store, shared := initializeSessionStore(context.Background(), cfg, sm, logging.NewNoopLogger())
	assert.Same(t, sm.GetSessionTokenStore(), store, "the manager's store must be used, not a second open")
	assert.True(t, shared, "a manager-owned store must be reported as shared")
}

// TestInitializeSessionStore_ManagerWithoutStoreOpensOwn covers choice (d): a
// manager that supplies no session-token store leaves the existing open path.
func TestInitializeSessionStore_ManagerWithoutStoreOpensOwn(t *testing.T) {
	t.Parallel()
	cfg := servernewCharConfig(t)
	sm := interfaces.NewStorageManagerFromStores(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil)
	require.Nil(t, sm.GetSessionTokenStore())

	store, shared := initializeSessionStore(context.Background(), cfg, sm, logging.NewNoopLogger())
	require.NotNil(t, store)
	assert.False(t, shared, "a store the server opened itself is not shared")
	_, isMem := store.(*session.MemStore)
	assert.False(t, isMem, "a configured SQLitePath must yield a durable store")
	if c, ok := store.(interface{ Close() error }); ok {
		t.Cleanup(func() { _ = c.Close() })
	}
}

// TestInitializeSessionStore_EmptyPathIgnoresManagerStore pins that the
// in-memory fallback stays reachable exactly when SQLitePath is empty, even if
// a manager supplies a store.
func TestInitializeSessionStore_EmptyPathIgnoresManagerStore(t *testing.T) {
	t.Parallel()
	cfg := servernewCharConfig(t)
	sm, err := interfaces.CreateOSSStorageManager(cfg.Storage.FlatfileRoot, cfg.Storage.SQLitePath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = sm.Close() })

	emptyCfg := &config.Config{Storage: &config.StorageConfig{SQLitePath: ""}}
	store, shared := initializeSessionStore(context.Background(), emptyCfg, sm, logging.NewNoopLogger())
	assert.False(t, shared)
	mem, ok := store.(*session.MemStore)
	require.True(t, ok, "expected *session.MemStore, got %T", store)
	mem.Close()
}

func TestServerNew_SessionStoreSharesStorageManagerHandle(t *testing.T) {
	t.Parallel()
	srv, _ := sharedServer(t, plainShape)

	shared := srv.storageManager.GetSessionTokenStore()
	require.NotNil(t, shared)
	assert.Same(t, shared, srv.sessionStore, "the server must use the storage manager's session-token store")
	assert.True(t, srv.sessionStoreShared, "the server must record that the storage manager owns the handle")
}

func TestServerNew_SessionsSurviveRestart(t *testing.T) {
	t.Parallel()
	cfg := servernewCharConfig(t)
	ctx := context.Background()
	hash := session.HashToken("restart-token-6672")

	first, err := newOnSeededDatabases(t, cfg, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = first.Stop() })
	require.NoError(t, first.sessionStore.Set(ctx, hash, sharedHandleTestSession("sess-restart-6672")))
	require.NoError(t, first.Stop())

	second, err := New(cfg, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = second.Stop() })
	got, err := second.sessionStore.Get(ctx, hash)
	require.NoError(t, err, "a session written before the restart must survive it")
	assert.Equal(t, "sess-restart-6672", got.ID)
}

func TestServerStop_SharedSessionStoreOutlivesServerTeardownAndClosesWithStorageManager(t *testing.T) {
	t.Parallel()
	rec := &recordingLogger{}
	srv := servernewCharNewServer(t, servernewCharConfig(t), rec)
	ctx := context.Background()
	hash := session.HashToken("stop-token-6672")
	require.NoError(t, srv.sessionStore.Set(ctx, hash, sharedHandleTestSession("sess-stop-6672")))

	// The server's own session-store teardown must leave the shared handle open:
	// the business stores and the session store are still usable.
	srv.closeEntityGraphAndSessionStore()
	_, err := srv.sessionStore.Get(ctx, hash)
	require.NoError(t, err, "the server must not close the handle the storage manager owns")
	mustCreateTenantForWiring(t, srv.storageManager.GetTenantStore(), "shared-6672", "shared-6672", "")
	tenant, err := srv.storageManager.GetTenantStore().GetTenant(ctx, "shared-6672")
	require.NoError(t, err, "the business stores must stay usable after the server's session teardown")
	assert.Equal(t, "shared-6672", tenant.ID)

	require.NoError(t, srv.Stop())
	assert.False(t, rec.containsAny("Failed to close session store"))
	assert.False(t, rec.containsAny("database is closed"))

	// The storage manager closed the shared handle during Stop.
	_, err = srv.sessionStore.Get(ctx, hash)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "database is closed")
}
