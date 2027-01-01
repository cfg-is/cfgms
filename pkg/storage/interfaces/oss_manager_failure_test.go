// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package interfaces_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// TestCreateOSSStorageManager_BundleStoreInitFailureFailsConstruction prepares a
// real file whose upgrade_records DDL fails (an index carries the name), so the
// bundle's own upgrade Initialize fails and manager construction fails with it.
func TestCreateOSSStorageManager_BundleStoreInitFailureFailsConstruction(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfgms.db")
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	_, err = db.Exec(`CREATE TABLE collision_seed (x TEXT)`)
	require.NoError(t, err)
	_, err = db.Exec(`CREATE INDEX upgrade_records ON collision_seed (x)`)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	sm, err := interfaces.CreateOSSStorageManager(filepath.Join(dir, "flatfile"), path)
	require.Error(t, err)
	assert.Nil(t, sm)
}

// bundleWithoutUpgradeProvider is the real SQLite provider with its optional
// creators hidden. Its bundle leaves Upgrade nil, and it supplies an
// UpgradeStoreCreator that fails, so the manager's fallback creator runs after
// the bundle's shared handle is already open.
type bundleWithoutUpgradeProvider struct {
	interfaces.StorageProvider
	opener interfaces.BusinessStoreOpener
	bundle *interfaces.BusinessStoreBundle
}

var errBundleFallbackCreator = errors.New("injected: upgrade store creation failed")

func (p *bundleWithoutUpgradeProvider) OpenBusinessStores(path string) (*interfaces.BusinessStoreBundle, error) {
	bundle, err := p.opener.OpenBusinessStores(path)
	if err != nil {
		return nil, err
	}
	bundle.Upgrade = nil
	p.bundle = bundle
	return bundle, nil
}

func (p *bundleWithoutUpgradeProvider) CreateUpgradeStore(map[string]interface{}) (business.UpgradeStore, error) {
	return nil, errBundleFallbackCreator
}

// TestCreateOSSStorageManager_FallbackCreatorFailureReleasesBundleHandle proves
// that when a fallback creator fails after the bundle opened, construction fails
// and the bundle's shared handle is closed rather than leaked.
func TestCreateOSSStorageManager_FallbackCreatorFailureReleasesBundleHandle(t *testing.T) {
	original, err := interfaces.GetStorageProvider("sqlite")
	require.NoError(t, err)
	opener, ok := original.(interfaces.BusinessStoreOpener)
	require.True(t, ok)
	wrapper := &bundleWithoutUpgradeProvider{StorageProvider: original, opener: opener}
	interfaces.RegisterStorageProvider(wrapper)
	t.Cleanup(func() { interfaces.RegisterStorageProvider(original) })

	dir := t.TempDir()
	sm, err := interfaces.CreateOSSStorageManager(filepath.Join(dir, "flatfile"), filepath.Join(dir, "cfgms.db"))
	require.Error(t, err)
	assert.ErrorIs(t, err, errBundleFallbackCreator)
	assert.Nil(t, sm)

	require.NotNil(t, wrapper.bundle, "the bundle must have been opened before the creator failed")
	_, err = wrapper.bundle.Tenant.GetTenant(context.Background(), "any")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "database is closed")
}
