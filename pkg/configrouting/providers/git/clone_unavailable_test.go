// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package git

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// TestGitConfigStore_UnavailableCloneIsNotAMissingDocument: a read from a store
// whose clone is gone (removed after the store left the router cache) or that
// was retired fails with ErrCloneUnavailable, never with ErrConfigNotFound. A
// "not found" from a clone that is not there would let the inheritance resolver
// read every git level as absent and the controller answer a steward "no
// configuration", which makes the steward drop the configuration it enforces.
func TestGitConfigStore_UnavailableCloneIsNotAMissingDocument(t *testing.T) {
	key := &cfgconfig.ConfigKey{TenantID: "tenant1", Namespace: "stewards", Name: "steward-a"}
	newStore := func(t *testing.T) *GitConfigStore {
		t.Helper()
		remoteDir := createBareRemote(t, map[string][]byte{"configs/stewards/steward-a.yaml": []byte("steward:\n  id: steward-a\n")})
		workDir := t.TempDir()
		store, err := NewGitConfigStore(context.Background(), makeSource(remoteDir, "configs"), "tenant1", newMemorySecretStore(nil), workDir, logging.NewNoopLogger())
		require.NoError(t, err)
		_, err = store.GetConfig(context.Background(), key)
		require.NoError(t, err, "the document is readable while the clone is there")
		return store
	}

	t.Run("clone removed", func(t *testing.T) {
		store := newStore(t)
		require.NoError(t, RemoveCloneDir(store.workDir, store.RepoDir()))
		_, err := store.GetConfig(context.Background(), key)
		require.Error(t, err)
		assert.NotErrorIs(t, err, cfgconfig.ErrConfigNotFound)
	})
	t.Run("clone partly removed", func(t *testing.T) {
		// A removal in progress: the document and the .git directory are gone,
		// the clone directory is still there.
		store := newStore(t)
		require.NoError(t, os.RemoveAll(filepath.Join(store.RepoDir(), ".git")))
		require.NoError(t, os.Remove(filepath.Join(store.RepoDir(), "configs", "stewards", "steward-a.yaml")))
		_, err := store.GetConfig(context.Background(), key)
		assert.ErrorIs(t, err, ErrCloneUnavailable)
		assert.NotErrorIs(t, err, cfgconfig.ErrConfigNotFound)
	})
	t.Run("store retired", func(t *testing.T) {
		store := newStore(t)
		store.Retire()
		_, err := store.GetConfig(context.Background(), key)
		assert.ErrorIs(t, err, ErrCloneUnavailable)
		assert.NotErrorIs(t, err, cfgconfig.ErrConfigNotFound)
		_, err = store.ListConfigs(context.Background(), &cfgconfig.ConfigFilter{TenantID: "tenant1", Namespace: "stewards"})
		assert.ErrorIs(t, err, ErrCloneUnavailable)
	})
	t.Run("document missing from an intact clone", func(t *testing.T) {
		store := newStore(t)
		_, err := store.GetConfig(context.Background(), &cfgconfig.ConfigKey{TenantID: "tenant1", Namespace: "stewards", Name: "steward-b"})
		assert.ErrorIs(t, err, cfgconfig.ErrConfigNotFound, "a document the clone does not hold is absent")
	})
}
