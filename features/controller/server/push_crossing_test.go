// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"errors"
	"fmt"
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
	pushCrossingRoot = "root"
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

// pushCrossingCase names what one case stores: a client tenant below its own MSP
// tenant, and a push. Cases with different suffixes can use one controller.
type pushCrossingCase struct {
	msp, client, push string
}

// seedPushCrossingRoot creates the tenant every pushCrossingCase lies below.
func seedPushCrossingRoot(t *testing.T, srv *Server) {
	t.Helper()
	_, err := srv.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: pushCrossingRoot})
	require.NoError(t, err)
}

// seedPushCrossingCase creates msp-a > client-1 below the root tenant, with suffix
// added to both names.
func seedPushCrossingCase(t *testing.T, srv *Server, suffix string) pushCrossingCase {
	t.Helper()
	c := pushCrossingCase{msp: "msp-a" + suffix, client: "client-1" + suffix, push: "push-crossing" + suffix}
	for _, req := range []*tenant.TenantRequest{{ID: c.msp, ParentID: pushCrossingRoot}, {ID: c.client, ParentID: c.msp}} {
		_, err := srv.tenantManager.CreateTenant(context.Background(), req)
		require.NoError(t, err)
	}
	return c
}

func (c pushCrossingCase) grant(t *testing.T, srv *Server) {
	t.Helper()
	now := time.Now().UTC()
	require.NoError(t, srv.storageManager.GetTenantCrossingStore().CreateTenantCrossing(context.Background(), &business.TenantCrossing{
		ID: "grant-" + c.msp, TenantID: c.msp, Kind: business.TenantCrossingKindGrant, GrantedBy: "msp-a-admin",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
}

func (c pushCrossingCase) endGrant(t *testing.T, srv *Server) {
	t.Helper()
	require.NoError(t, srv.storageManager.GetTenantCrossingStore().RevokeTenantCrossing(context.Background(), "grant-"+c.msp))
}

// seedInterruptedPush stores a push in progress for targets, as a node that stopped
// during the fan-out leaves it. The push ends with the test, so that the next case on
// this controller replays only its own.
func (c pushCrossingCase) seedInterruptedPush(t *testing.T, srv *Server, boundary business.PushCrossingBoundary, targets ...string) {
	t.Helper()
	cfg, data := resumeTestPayload(t, "cfg-crossing", pushCrossingRoot)
	store := srv.storageManager.GetPushStore()
	require.NoError(t, store.CreatePush(context.Background(), &business.PushRecord{
		ID: c.push, ConfigID: cfg.ConfigID, TenantID: cfg.TenantID, Version: cfg.Version,
		Status: business.PushStatusInProgress, InitiatedBy: "root-op", Data: data,
		TargetStewardIDs: targets, CrossingBoundary: boundary,
	}))
	t.Cleanup(func() {
		assert.NoError(t, store.UpdatePushStatus(context.Background(), c.push, business.PushStatusFailed))
	})
}

func (c pushCrossingCase) requireStatus(t *testing.T, srv *Server, want business.PushStatus) {
	t.Helper()
	record, err := srv.storageManager.GetPushStore().GetPush(context.Background(), c.push)
	require.NoError(t, err)
	assert.Equal(t, want, record.Status)
}

// TestLeaderResumePendingPushes_CrossingDecision covers a replayed push whose one
// target is a steward of a client tenant.
func TestLeaderResumePendingPushes_CrossingDecision(t *testing.T) {
	t.Parallel()
	endCrossing := func(t *testing.T, srv *Server, c pushCrossingCase) {
		c.grant(t, srv)
		c.endGrant(t, srv)
	}
	grantCrossing := func(t *testing.T, srv *Server, c pushCrossingCase) { c.grant(t, srv) }
	tests := []struct {
		name     string
		boundary business.PushCrossingBoundary
		setup    func(*testing.T, *Server, pushCrossingCase)
		sent     bool
	}{
		{"root caller, crossing ended", business.PushCrossingBoundarySubject, endCrossing, false},
		{"root caller, crossing active", business.PushCrossingBoundarySubject, grantCrossing, true},
		{"tenant caller, no crossing", business.PushCrossingBoundaryExempt, nil, true},
		{"unknown origin, crossing active", business.PushCrossingBoundaryUnknown, grantCrossing, false},
		{"crossing lookup fails", business.PushCrossingBoundarySubject, func(t *testing.T, srv *Server, c pushCrossingCase) {
			c.grant(t, srv)
			store := srv.storageManager.GetTenantCrossingStore()
			srv.httpServer.SetTenantCrossingStore(brokenCrossingStore{store})
			t.Cleanup(func() { srv.httpServer.SetTenantCrossingStore(store) })
		}, false},
		{"no API server", business.PushCrossingBoundaryExempt, func(t *testing.T, srv *Server, _ pushCrossingCase) {
			httpServer := srv.httpServer
			srv.httpServer = nil
			// Restored before the server's own Stop, which was registered earlier.
			t.Cleanup(func() { srv.httpServer = httpServer })
		}, false},
	}
	srv, _ := newResumeTestServer(t)
	seedPushCrossingRoot(t, srv)
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := seedPushCrossingCase(t, srv, fmt.Sprintf("-case-%d", i))
			rcp := recordPushesOf(t, srv)
			stewardID := registerResumeStewardInTenant(t, srv, "crossing-"+c.client, c.client)
			c.seedInterruptedPush(t, srv, tt.boundary, stewardID)
			if tt.setup != nil {
				tt.setup(t, srv, c)
			}

			rcp.wg.Add(1) // a send that must not happen fails an assertion, not Done
			srv.resumePendingPushes(context.Background())

			if tt.sent {
				assert.Equal(t, []string{stewardID}, rcp.ReceivedIDs())
				c.requireStatus(t, srv, business.PushStatusCompleted)
				return
			}
			assert.Empty(t, rcp.ReceivedIDs())
			c.requireStatus(t, srv, business.PushStatusFailed)
		})
	}
}

// TestLeaderResumePendingPushes_JudgesTheStewardsCurrentTenant: both targets were in
// the root tenant when the push was accepted. The one that moved to a client tenant is
// withheld, the other still receives the push, and the replay leaves the withheld
// steward's delivery row alone.
func TestLeaderResumePendingPushes_JudgesTheStewardsCurrentTenant(t *testing.T) {
	t.Parallel()
	srv, rcp := newResumeTestServer(t)
	seedPushCrossingRoot(t, srv)
	c := seedPushCrossingCase(t, srv, "")
	ctx := context.Background()
	stays := registerResumeStewardInTenant(t, srv, "crossing-stays", pushCrossingRoot)
	moved := registerResumeStewardInTenant(t, srv, "crossing-moved", pushCrossingRoot)
	c.seedInterruptedPush(t, srv, business.PushCrossingBoundarySubject, stays, moved)
	commandStore := srv.storageManager.GetCommandStore()
	require.NoError(t, commandStore.CreateCommandRecord(ctx, &business.CommandRecord{
		ID: c.push + "-" + moved, Type: string(controlplaneTypes.CommandSyncConfig), StewardID: moved,
		TenantID: pushCrossingRoot, Payload: map[string]interface{}{"push_id": c.push},
		DeliveryStatus: business.DeliveryStatusPending,
	}))
	require.NoError(t, srv.controllerService.UpdateStewardTenant(moved, c.client))

	rcp.wg.Add(2)
	srv.resumePendingPushes(ctx)

	assert.Equal(t, []string{stays}, rcp.ReceivedIDs())
	c.requireStatus(t, srv, business.PushStatusCompleted)
	row, err := commandStore.GetCommandRecord(ctx, c.push+"-"+moved)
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
	seedPushCrossingRoot(t, srv)
	c := seedPushCrossingCase(t, srv, "")
	ctx := context.Background()
	const stewardID = "steward-gate-wiring"
	require.NoError(t, srv.storageManager.GetStewardStore().RegisterSteward(ctx, &business.StewardRecord{
		ID: stewardID, TenantID: c.client, Status: business.StewardStatusActive,
	}))
	c.seedInterruptedPush(t, srv, business.PushCrossingBoundarySubject, stewardID)
	commandStore := srv.storageManager.GetCommandStore()
	require.NoError(t, commandStore.CreateCommandRecord(ctx, &business.CommandRecord{
		ID: "cmd-gate-wiring", Type: string(controlplaneTypes.CommandSyncConfig), StewardID: stewardID,
		TenantID: c.client, Payload: map[string]interface{}{"push_id": c.push},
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
	t.Parallel()
	srv, _ := newResumeTestServer(t)
	seedPushCrossingRoot(t, srv)
	for i, tt := range []struct {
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
			c := seedPushCrossingCase(t, srv, fmt.Sprintf("-case-%d", i))
			rcp := recordPushesOf(t, srv)
			ctx := context.Background()
			moved := registerResumeStewardInTenant(t, srv, "crossing-peer-moved-"+c.client, pushCrossingRoot)
			store := srv.storageManager.GetStewardStore()
			require.NoError(t, store.RegisterSteward(ctx, &business.StewardRecord{
				ID: moved, TenantID: c.client, Status: business.StewardStatusActive,
			}))
			c.seedInterruptedPush(t, srv, tt.boundary, moved)
			if tt.crossing {
				c.grant(t, srv)
			}
			if tt.unreadable {
				srv.controllerService.SetStewardStore(unreadableStewardStore{store})
				t.Cleanup(func() { srv.controllerService.SetStewardStore(store) })
			}

			rcp.wg.Add(1) // a send that must not happen fails an assertion, not Done
			srv.resumePendingPushes(ctx)

			c.requireStatus(t, srv, tt.status)
			if tt.sent {
				assert.Equal(t, []string{moved}, rcp.ReceivedIDs())
				return
			}
			assert.Empty(t, rcp.ReceivedIDs())
		})
	}
}
