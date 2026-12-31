// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	common "github.com/cfgis/cfgms/api/proto/common"
	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/config"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	sdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// The tag store is a file of the node. newControllerService tells the service so in cluster
// mode, and a role that selects by tag is then not decided for a steward the node knows only
// from its durable record. The only node of a deployment decides it.
func TestNewControllerService_TagsAreNodeLocalInAClusterOnly(t *testing.T) {
	t.Parallel()
	const stewardID = "steward-of-a-peer"
	for mode, wantErr := range map[string]bool{"single": false, "cluster": true} {
		t.Run(mode, func(t *testing.T) {
			ctx := ctxkeys.WithSystem(context.Background())
			logger := logging.NewNoopLogger()
			storageManager := pkgtesting.SetupTestStorage(t)
			require.NoError(t, storageManager.GetTenantStore().CreateTenant(ctx,
				&business.TenantData{ID: "tenant-a", Name: "tenant-a", Status: business.TenantStatusActive}))
			role, err := json.Marshal(map[string]interface{}{"name": "kiosk", "selector": "tag:kiosk", "fragment": stewardtypes.StewardConfig{}})
			require.NoError(t, err)
			require.NoError(t, storageManager.GetConfigStore().StoreConfig(ctx, &cfgconfig.ConfigEntry{
				Key:  &cfgconfig.ConfigKey{TenantID: "tenant-a", Namespace: "role-policies", Name: "kiosk"},
				Data: role, Format: cfgconfig.ConfigFormatJSON,
			}))
			dnaConfig := fleetStorage.DefaultConfig()
			dnaConfig.DataDir = t.TempDir()
			dnaStorage, err := fleetStorage.NewManager(dnaConfig, logger)
			require.NoError(t, err)

			opened := openedStoreList{dnaStorage.Close}
			t.Cleanup(func() { opened.releaseAll(logger) })
			cfg := &config.Config{
				HA:      &config.HAConfig{Mode: mode},
				Storage: &config.StorageConfig{SQLitePath: filepath.Join(t.TempDir(), "controller.db")},
			}
			controllerService, tags, err := newControllerService(cfg, logger, storageManager,
				tenant.NewManager(storageManager.GetTenantStore(), nil), dnaStorage, &opened)
			require.NoError(t, err)
			require.NotNil(t, tags)

			// Another node registers the steward after this node has loaded its registry.
			require.NoError(t, storageManager.GetStewardStore().RegisterSteward(ctx,
				&business.StewardRecord{ID: stewardID, TenantID: "tenant-a", Status: business.StewardStatusActive}))
			osFragment, err := sdna.NewFragment("host:os", "test", sdna.MapState{"os": "linux"})
			require.NoError(t, err)
			require.NoError(t, dnaStorage.Store(ctx, stewardID, &common.DNA{Id: stewardID, Fragments: []*common.Fragment{osFragment}},
				&fleetStorage.StoreOptions{TenantID: "tenant-a", Status: "active"}))
			svc := service.NewConfigurationServiceV2(logger, storageManager, controllerService)
			t.Cleanup(svc.Close)
			_, err = svc.GetEffectiveConfiguration(ctx, "tenant-a", stewardID)
			if wantErr {
				assert.ErrorContains(t, err, "the tags of the steward are not known on this node")
				return
			}
			assert.NoError(t, err)
		})
	}
}
