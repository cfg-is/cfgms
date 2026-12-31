// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	pushCrossingRoot   = "root"
	pushCrossingClient = "client-1"
	pushCrossingID     = "push-crossing-1"
)

// brokenCrossingStore is a real crossing store whose exact-tenant lookup fails.
type brokenCrossingStore struct {
	business.TenantCrossingStore
}

func (brokenCrossingStore) HasActiveTenantCrossing(context.Context, string, string) (bool, error) {
	return false, errors.New("forced crossing lookup failure")
}

// unreadableStewardStore is a real steward store whose record list cannot be read.
type unreadableStewardStore struct {
	business.StewardStore
}

func (unreadableStewardStore) ListStewards(context.Context) ([]*business.StewardRecord, error) {
	return nil, errors.New("forced steward list failure")
}

// seedPushCrossingTenants creates root > msp-a > client-1.
func seedPushCrossingTenants(t *testing.T, srv *Server) {
	t.Helper()
	for _, req := range []*tenant.TenantRequest{
		{ID: pushCrossingRoot},
		{ID: "msp-a", ParentID: pushCrossingRoot},
		{ID: pushCrossingClient, ParentID: "msp-a"},
	} {
		_, err := srv.tenantManager.CreateTenant(context.Background(), req)
		require.NoError(t, err)
	}
}

func grantPushCrossing(t *testing.T, srv *Server) {
	t.Helper()
	now := time.Now().UTC()
	require.NoError(t, srv.storageManager.GetTenantCrossingStore().CreateTenantCrossing(context.Background(), &business.TenantCrossing{
		ID: "grant-1", TenantID: "msp-a", Kind: business.TenantCrossingKindGrant, GrantedBy: "msp-a-admin",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
}

// seedInterruptedPush stores a push in progress for targets, as a node that stopped
// during the fan-out leaves it.
func seedInterruptedPush(t *testing.T, srv *Server, boundary business.PushCrossingBoundary, targets ...string) {
	t.Helper()
	cfg, data := resumeTestPayload(t, "cfg-crossing", pushCrossingRoot)
	require.NoError(t, srv.storageManager.GetPushStore().CreatePush(context.Background(), &business.PushRecord{
		ID: pushCrossingID, ConfigID: cfg.ConfigID, TenantID: cfg.TenantID, Version: cfg.Version,
		Status: business.PushStatusInProgress, InitiatedBy: "root-op", Data: data,
		TargetStewardIDs: targets, CrossingBoundary: boundary,
	}))
}

func requirePushStatus(t *testing.T, srv *Server, want business.PushStatus) {
	t.Helper()
	record, err := srv.storageManager.GetPushStore().GetPush(context.Background(), pushCrossingID)
	require.NoError(t, err)
	assert.Equal(t, want, record.Status)
}

// TestLeaderResumePendingPushes_CrossingDecision covers a replayed push whose one
// target is a steward of a client tenant.
func TestLeaderResumePendingPushes_CrossingDecision(t *testing.T) {
	endCrossing := func(t *testing.T, srv *Server) {
		grantPushCrossing(t, srv)
		require.NoError(t, srv.storageManager.GetTenantCrossingStore().RevokeTenantCrossing(context.Background(), "grant-1"))
	}
	tests := []struct {
		name     string
		boundary business.PushCrossingBoundary
		setup    func(*testing.T, *Server)
		sent     bool
	}{
		{"root caller, crossing ended", business.PushCrossingBoundarySubject, endCrossing, false},
		{"root caller, crossing active", business.PushCrossingBoundarySubject, grantPushCrossing, true},
		{"tenant caller, no crossing", business.PushCrossingBoundaryExempt, nil, true},
		{"unknown origin, crossing active", business.PushCrossingBoundaryUnknown, grantPushCrossing, false},
		{"crossing lookup fails", business.PushCrossingBoundarySubject, func(t *testing.T, srv *Server) {
			grantPushCrossing(t, srv)
			srv.httpServer.SetTenantCrossingStore(brokenCrossingStore{srv.storageManager.GetTenantCrossingStore()})
		}, false},
		{"no API server", business.PushCrossingBoundaryExempt, func(t *testing.T, srv *Server) {
			httpServer := srv.httpServer
			srv.httpServer = nil
			// Restored before the server's own Stop, which was registered earlier.
			t.Cleanup(func() { srv.httpServer = httpServer })
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, rcp := newResumeTestServer(t)
			seedPushCrossingTenants(t, srv)
			stewardID := registerResumeStewardInTenant(t, srv, "crossing-client", pushCrossingClient)
			seedInterruptedPush(t, srv, tt.boundary, stewardID)
			if tt.setup != nil {
				tt.setup(t, srv)
			}

			rcp.wg.Add(1) // a send that must not happen fails an assertion, not Done
			srv.resumePendingPushes(context.Background())

			if tt.sent {
				assert.Equal(t, []string{stewardID}, rcp.ReceivedIDs())
				requirePushStatus(t, srv, business.PushStatusCompleted)
				return
			}
			assert.Empty(t, rcp.ReceivedIDs())
			requirePushStatus(t, srv, business.PushStatusFailed)
		})
	}
}

// TestLeaderResumePendingPushes_JudgesTheStewardsCurrentTenant: both targets were in
// the root tenant when the push was accepted. The one that moved to a client tenant is
// withheld, the other still receives the push, and the replay leaves the withheld
// steward's delivery row alone.
func TestLeaderResumePendingPushes_JudgesTheStewardsCurrentTenant(t *testing.T) {
	srv, rcp := newResumeTestServer(t)
	seedPushCrossingTenants(t, srv)
	ctx := context.Background()
	stays := registerResumeStewardInTenant(t, srv, "crossing-stays", pushCrossingRoot)
	moved := registerResumeStewardInTenant(t, srv, "crossing-moved", pushCrossingRoot)
	seedInterruptedPush(t, srv, business.PushCrossingBoundarySubject, stays, moved)
	commandStore := srv.storageManager.GetCommandStore()
	require.NoError(t, commandStore.CreateCommandRecord(ctx, &business.CommandRecord{
		ID: pushCrossingID + "-" + moved, Type: string(controlplaneTypes.CommandSyncConfig), StewardID: moved,
		TenantID: pushCrossingRoot, Payload: map[string]interface{}{"push_id": pushCrossingID},
		DeliveryStatus: business.DeliveryStatusPending,
	}))
	require.NoError(t, srv.controllerService.UpdateStewardTenant(moved, pushCrossingClient))

	rcp.wg.Add(2)
	srv.resumePendingPushes(ctx)

	assert.Equal(t, []string{stays}, rcp.ReceivedIDs())
	requirePushStatus(t, srv, business.PushStatusCompleted)
	row, err := commandStore.GetCommandRecord(ctx, pushCrossingID+"-"+moved)
	require.NoError(t, err)
	assert.Equal(t, business.DeliveryStatusPending, row.DeliveryStatus)
}

// TestServer_New_WiresPushDeliveryGateIntoDrainHook drives the drain hook that New
// built for the control plane. Without the gate the push row would stay pending
// instead of ending with the gate's code.
func TestServer_New_WiresPushDeliveryGateIntoDrainHook(t *testing.T) {
	t.Parallel()
	srv := servernewCharNewServer(t, servernewhatransportCharTransportConfig(t), logging.NewNoopLogger())
	require.NotNil(t, srv.drainHook)
	seedPushCrossingTenants(t, srv)
	ctx := context.Background()
	const stewardID = "steward-gate-wiring"
	require.NoError(t, srv.storageManager.GetStewardStore().RegisterSteward(ctx, &business.StewardRecord{
		ID: stewardID, TenantID: pushCrossingClient, Status: business.StewardStatusActive,
	}))
	seedInterruptedPush(t, srv, business.PushCrossingBoundarySubject, stewardID)
	commandStore := srv.storageManager.GetCommandStore()
	require.NoError(t, commandStore.CreateCommandRecord(ctx, &business.CommandRecord{
		ID: "cmd-gate-wiring", Type: string(controlplaneTypes.CommandSyncConfig), StewardID: stewardID,
		TenantID: pushCrossingClient, Payload: map[string]interface{}{"push_id": pushCrossingID},
		DeliveryStatus: business.DeliveryStatusPending,
	}))

	require.NoError(t, srv.drainHook.OnConnect(ctx, stewardID))

	row, err := commandStore.GetCommandRecord(ctx, "cmd-gate-wiring")
	require.NoError(t, err)
	assert.Equal(t, business.DeliveryStatusRejected, row.DeliveryStatus)
	assert.Equal(t, business.DeliveryDetailPushCrossingNotActive, row.DeliveryDetail)
}

// TestLeaderResumePendingPushes_StewardMovedThroughPeerNode: this node's registry entry
// still names the root tenant, but the steward record names the client tenant a peer node
// moved the steward to. The replay is judged on the record. When the record cannot be
// read, a push that needs the decision is not sent and stays in progress.
func TestLeaderResumePendingPushes_StewardMovedThroughPeerNode(t *testing.T) {
	for _, tt := range []struct {
		name       string
		boundary   business.PushCrossingBoundary
		crossing   bool
		unreadable bool
		sent       bool
		status     business.PushStatus
	}{
		{"no crossing", business.PushCrossingBoundarySubject, false, false, false, business.PushStatusFailed},
		{"active crossing", business.PushCrossingBoundarySubject, true, false, true, business.PushStatusCompleted},
		{"records unreadable", business.PushCrossingBoundarySubject, true, true, false, business.PushStatusInProgress},
		{"records unreadable, unknown origin", business.PushCrossingBoundaryUnknown, true, true, false, business.PushStatusInProgress},
		{"records unreadable, exempt caller", business.PushCrossingBoundaryExempt, false, true, true, business.PushStatusCompleted},
	} {
		t.Run(tt.name, func(t *testing.T) {
			srv, rcp := newResumeTestServer(t)
			seedPushCrossingTenants(t, srv)
			ctx := context.Background()
			moved := registerResumeStewardInTenant(t, srv, "crossing-peer-moved", pushCrossingRoot)
			store := srv.storageManager.GetStewardStore()
			require.NoError(t, store.RegisterSteward(ctx, &business.StewardRecord{
				ID: moved, TenantID: pushCrossingClient, Status: business.StewardStatusActive,
			}))
			seedInterruptedPush(t, srv, tt.boundary, moved)
			if tt.crossing {
				grantPushCrossing(t, srv)
			}
			if tt.unreadable {
				srv.controllerService.SetStewardStore(unreadableStewardStore{store})
			}

			rcp.wg.Add(1) // a send that must not happen fails an assertion, not Done
			srv.resumePendingPushes(ctx)

			requirePushStatus(t, srv, tt.status)
			if tt.sent {
				assert.Equal(t, []string{moved}, rcp.ReceivedIDs())
				return
			}
			assert.Empty(t, rcp.ReceivedIDs())
		})
	}
}
