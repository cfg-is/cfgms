// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/pkg/config"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	storageifaces "github.com/cfgis/cfgms/pkg/storage/interfaces"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// seedLauncherDeclaration stores a steward document holding only a launcher
// declaration, as the launcher rollout API leaves it, straight into the real store.
func seedLauncherDeclaration(t *testing.T, svc *ConfigurationServiceV2, tenantID, stewardID, version string) {
	t.Helper()
	doc := &stewardtypes.StewardConfig{}
	doc.Steward.Upgrade.DesiredLauncherVersion = version
	data, err := yaml.Marshal(doc)
	require.NoError(t, err)
	require.NoError(t, svc.GetConfigStore().StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
		Key:  &cfgconfig.ConfigKey{TenantID: tenantID, Namespace: "stewards", Name: stewardID},
		Data: data, Format: cfgconfig.ConfigFormatYAML,
	}))
}

func plainStewardConfig(id string) *stewardtypes.StewardConfig {
	return &stewardtypes.StewardConfig{Steward: stewardtypes.StewardSettings{ID: id}}
}

// Every general save path of the config service (SetConfiguration, which the steward
// config route and the workflow steps use; BatchSetConfigurations; DeleteConfiguration)
// keeps a stored launcher declaration and refuses to set or change one.
func TestLauncherDeclaration_GeneralSavePathsKeepIt(t *testing.T) {
	svc := newDirectoryTestService(t, "tenant-a")
	ctx := ctxkeys.WithSystem(context.Background())

	t.Run("SetConfiguration carries it forward", func(t *testing.T) {
		seedLauncherDeclaration(t, svc, "tenant-a", "s-set", "v1.4.0")
		require.NoError(t, svc.SetConfiguration(ctx, "tenant-a", "s-set", plainStewardConfig("s-set")))
		stored, err := svc.configManager.GetConfiguration(ctx, "tenant-a", "s-set")
		require.NoError(t, err)
		assert.Equal(t, "v1.4.0", stored.Steward.Upgrade.DesiredLauncherVersion)
	})

	t.Run("SetConfiguration refuses a change", func(t *testing.T) {
		seedLauncherDeclaration(t, svc, "tenant-a", "s-change", "v1.4.0")
		cfg := plainStewardConfig("s-change")
		cfg.Steward.Upgrade.DesiredLauncherVersion = "v1.6.0"
		err := svc.SetConfiguration(ctx, "tenant-a", "s-change", cfg)
		assert.ErrorIs(t, err, ErrLauncherDeclarationManaged)
	})

	t.Run("BatchSetConfigurations carries it forward and refuses a change", func(t *testing.T) {
		seedLauncherDeclaration(t, svc, "tenant-a", "s-batch", "v1.4.0")
		require.NoError(t, svc.BatchSetConfigurations(ctx, []*config.BatchConfigurationEntry{
			{TenantID: "tenant-a", StewardID: "s-batch", Config: plainStewardConfig("s-batch")},
		}))
		stored, err := svc.configManager.GetConfiguration(ctx, "tenant-a", "s-batch")
		require.NoError(t, err)
		assert.Equal(t, "v1.4.0", stored.Steward.Upgrade.DesiredLauncherVersion)

		set := plainStewardConfig("s-batch-new")
		set.Steward.Upgrade.AllowLauncherDowngrade = true
		err = svc.BatchSetConfigurations(ctx, []*config.BatchConfigurationEntry{
			{TenantID: "tenant-a", StewardID: "s-batch-new", Config: set},
		})
		assert.ErrorIs(t, err, ErrLauncherDeclarationManaged)
		_, getErr := svc.configManager.GetConfiguration(ctx, "tenant-a", "s-batch-new")
		assert.Error(t, getErr, "a refused batch stores nothing")
	})

	t.Run("DeleteConfiguration refuses while declared", func(t *testing.T) {
		seedLauncherDeclaration(t, svc, "tenant-a", "s-del", "v1.4.0")
		assert.ErrorIs(t, svc.DeleteConfiguration(ctx, "tenant-a", "s-del"), ErrLauncherDeclarationManaged)
		_, err := svc.configManager.GetConfiguration(ctx, "tenant-a", "s-del")
		assert.NoError(t, err, "the document stays")
	})
}

// readFailingConfigStore is the real test config store with one read failure injected:
// the read numbered failOn (1-based) fails; every other call, and the per-key lock
// directory AtomicDelete uses, is the real store's.
type readFailingConfigStore struct {
	cfgconfig.ConfigStore
	reads  atomic.Int64
	failOn int64
}

func (s *readFailingConfigStore) GetConfig(ctx context.Context, key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	if s.reads.Add(1) == s.failOn {
		return nil, errors.New("storage backend unavailable")
	}
	return s.ConfigStore.GetConfig(ctx, key)
}

func (s *readFailingConfigStore) AtomicLockRoot() string {
	return s.ConfigStore.(cfgconfig.AtomicLockDirProvider).AtomicLockRoot()
}

// DeleteConfiguration fails closed: a read failure at any point of the delete leaves the
// document (and its launcher declaration) in place.
func TestLauncherDeclaration_DeleteRefusedOnAnyReadError(t *testing.T) {
	for _, failOn := range []int64{1, 2} {
		sm := pkgtesting.SetupTestStorage(t)
		store := &readFailingConfigStore{ConfigStore: sm.GetConfigStore(), failOn: -1}
		composite := storageifaces.NewStorageManagerFromStores(store, sm.GetAuditStore(), sm.GetRBACStore(),
			sm.GetTenantStore(), sm.GetRegistrationTokenStore(), sm.GetSessionStore(), sm.GetStewardStore(),
			sm.GetCommandStore(), sm.GetTriggerStore(), sm.GetPushStore())
		svc := NewConfigurationServiceV2(logging.NewNoopLogger(), composite, nil)
		t.Cleanup(svc.Close)
		ctx := ctxkeys.WithSystem(context.Background())
		seedLauncherDeclaration(t, svc, "tenant-a", "s-read", "v1.4.0")

		store.reads.Store(0)
		store.failOn = failOn
		err := svc.DeleteConfiguration(ctx, "tenant-a", "s-read")
		assert.Error(t, err, "read %d fails: the delete must be refused", failOn)
		store.failOn = -1
		_, getErr := sm.GetConfigStore().GetConfig(context.Background(),
			&cfgconfig.ConfigKey{TenantID: "tenant-a", Namespace: "stewards", Name: "s-read"})
		assert.NoError(t, getErr, "read %d fails: the document stays", failOn)
	}
}
