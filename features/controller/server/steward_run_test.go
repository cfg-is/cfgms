// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

func TestStewardRun_ConfigAppliedEventReachesTheStore(t *testing.T) {
	ctx := context.Background()
	storage := pkgtesting.SetupTestStorage(t)
	store := storage.GetStewardStore()
	require.NoError(t, store.RegisterSteward(ctx, &business.StewardRecord{ID: "s-run", TenantID: "tenant-a"}))
	s := &Server{logger: logging.NewNoopLogger(), storageManager: storage}

	require.NoError(t, s.handleEventFromProvider(ctx, &controlplaneTypes.Event{
		ID: "evt-run", Type: controlplaneTypes.EventConfigApplied, StewardID: "s-run", Timestamp: time.Now(),
		Details: map[string]interface{}{
			"status": "ERROR", "config_version": "v1", "config_id": business.StewardConfigID("tenant-a", "c1"),
			"apply_outcomes": []interface{}{map[string]interface{}{
				"resource_id": "motd", "module_name": "file", "status": "failed", "error": "no such directory",
			}},
		},
	}))

	rec, err := store.GetSteward(ctx, "s-run")
	require.NoError(t, err)
	require.NotNil(t, rec.LastRun)
	assert.Equal(t, []business.StewardResourceNotApplied{{Resource: "motd", Module: "file", Reason: "no such directory"}},
		rec.LastRun.NotApplied)
}
