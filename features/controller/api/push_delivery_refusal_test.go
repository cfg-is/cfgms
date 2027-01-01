// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const refusalTestCaller = "push-op"

// failingCrossingLookupStore is a real crossing store whose exact-tenant lookup fails.
type failingCrossingLookupStore struct {
	business.TenantCrossingStore
}

func (failingCrossingLookupStore) HasActiveTenantCrossing(context.Context, string, string) (bool, error) {
	return false, errors.New("forced crossing lookup failure")
}

// failingTenantPathStore is a real tenant store whose path lookup fails.
type failingTenantPathStore struct {
	tenant.Store
}

func (failingTenantPathStore) GetTenantPath(context.Context, string) ([]string, error) {
	return nil, errors.New("forced tenant path failure")
}

// newPushRefusalServer is a server over the seedTenantTree hierarchy with real push
// and crossing stores.
func newPushRefusalServer(t *testing.T) *Server {
	t.Helper()
	server := wireCrossingStore(t, setupTestServer(t))
	seedTenantTree(t, server)
	server.pushStore = pkgtesting.SetupTestStorage(t).GetPushStore()
	require.NotNil(t, server.pushStore)
	return server
}

// storeRefusalPush stores a push made by refusalTestCaller and returns it as read back.
func storeRefusalPush(t *testing.T, server *Server, boundary business.PushCrossingBoundary) *business.PushRecord {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, server.pushStore.CreatePush(ctx, &business.PushRecord{
		ID: "push-refusal", ConfigID: "cfg-001", TenantID: "client-1", Version: "1.0.0",
		Status: business.PushStatusInProgress, InitiatedBy: refusalTestCaller, Data: []byte(`{}`),
		CrossingBoundary: boundary,
	}))
	record, err := server.pushStore.GetPush(ctx, "push-refusal")
	require.NoError(t, err)
	return record
}

// tenantStoreOf returns the real store behind server's tenant manager.
func tenantStoreOf(t *testing.T, server *Server) tenant.Store {
	t.Helper()
	v, ok := testTenantStores.Load(server.tenantManager)
	require.True(t, ok, "server was not built by a setupTestServer variant")
	return v.(tenant.Store)
}

// TestPushDeliveryRefusal_Decision covers both entry points of the later-delivery
// decision: by push ID (reconnect drain) and by record (startup replay).
func TestPushDeliveryRefusal_Decision(t *testing.T) {
	t.Parallel()
	const (
		allowed       = ""
		notActive     = "push_crossing_not_active"
		originUnknown = "push_origin_unknown_push_again"
	)
	crossing := func(tenantID, principalID string, kind business.TenantCrossingKind) func(*testing.T, *Server) {
		return func(t *testing.T, s *Server) {
			seedCrossing(t, s, "crossing-1", tenantID, principalID, refusalTestCaller, kind)
		}
	}
	tests := []struct {
		name          string
		boundary      business.PushCrossingBoundary
		stewardTenant string
		setup         func(*testing.T, *Server)
		want          string
	}{
		{"exempt caller needs no crossing", business.PushCrossingBoundaryExempt, "client-1", nil, allowed},
		{"subject without a crossing", business.PushCrossingBoundarySubject, "client-1", nil, notActive},
		{"subject, crossing on the steward's tenant", business.PushCrossingBoundarySubject, "client-1",
			crossing("client-1", refusalTestCaller, business.TenantCrossingKindBreakGlass), allowed},
		{"subject, crossing on the MSP covers its client", business.PushCrossingBoundarySubject, "client-1",
			crossing("msp-a", refusalTestCaller, business.TenantCrossingKindBreakGlass), allowed},
		{"subject, crossing on another MSP", business.PushCrossingBoundarySubject, "client-1",
			crossing("msp-b", refusalTestCaller, business.TenantCrossingKindBreakGlass), notActive},
		{"subject, crossing on root counts for nothing", business.PushCrossingBoundarySubject, "client-1",
			crossing(testRootTenantID, refusalTestCaller, business.TenantCrossingKindBreakGlass), notActive},
		{"subject, break-glass of another principal", business.PushCrossingBoundarySubject, "client-1",
			crossing("msp-a", "other-op", business.TenantCrossingKindBreakGlass), notActive},
		{"subject, a grant admits any root caller", business.PushCrossingBoundarySubject, "client-1",
			crossing("msp-a", "", business.TenantCrossingKindGrant), allowed},
		{"subject, crossing revoked", business.PushCrossingBoundarySubject, "client-1",
			func(t *testing.T, s *Server) {
				crossing("msp-a", refusalTestCaller, business.TenantCrossingKindBreakGlass)(t, s)
				require.NoError(t, s.tenantCrossingStore.RevokeTenantCrossing(context.Background(), "crossing-1"))
			}, notActive},
		{"subject, crossing expired", business.PushCrossingBoundarySubject, "client-1",
			func(t *testing.T, s *Server) {
				now := time.Now().UTC()
				require.NoError(t, s.tenantCrossingStore.CreateTenantCrossing(context.Background(), &business.TenantCrossing{
					ID: "crossing-expired", TenantID: "msp-a", PrincipalID: refusalTestCaller,
					Kind: business.TenantCrossingKindBreakGlass, GrantedBy: refusalTestCaller,
					CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour),
				}))
			}, notActive},
		{"subject, steward in the root tenant", business.PushCrossingBoundarySubject, testRootTenantID, nil, allowed},
		{"unknown, steward in the root tenant", business.PushCrossingBoundaryUnknown, testRootTenantID, nil, allowed},
		{"unknown, steward below root", business.PushCrossingBoundaryUnknown, "client-1",
			crossing("msp-a", "", business.TenantCrossingKindGrant), originUnknown},
		{"unrecognised value acts as unknown", business.PushCrossingBoundary("something-else"), "client-1",
			crossing("msp-a", "", business.TenantCrossingKindGrant), originUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := newPushRefusalServer(t)
			if tt.setup != nil {
				tt.setup(t, server)
			}
			record := storeRefusalPush(t, server, tt.boundary)

			got, err := server.PushDeliveryRefusal(context.Background(), record.ID, tt.stewardTenant)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got, "by push ID")

			got, err = server.PushRecordDeliveryRefusal(context.Background(), record, tt.stewardTenant)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got, "by record")
		})
	}
}

func TestPushDeliveryRefusal_MissingRecordIsUnknownOrigin(t *testing.T) {
	server := newPushRefusalServer(t)
	seedCrossing(t, server, "grant-1", "msp-a", "", "msp-a-admin", business.TenantCrossingKindGrant)
	ctx := context.Background()

	got, err := server.PushDeliveryRefusal(ctx, "no-such-push", "client-1")
	require.NoError(t, err)
	assert.Equal(t, business.DeliveryDetailPushOriginUnknown, got)

	got, err = server.PushRecordDeliveryRefusal(ctx, nil, "client-1")
	require.NoError(t, err)
	assert.Equal(t, business.DeliveryDetailPushOriginUnknown, got)

	got, err = server.PushDeliveryRefusal(ctx, "no-such-push", testRootTenantID)
	require.NoError(t, err)
	assert.Empty(t, got, "a steward of the root tenant needs no known origin")
}

// TestPushDeliveryRefusal_UndecidableIsAnError proves that a failed lookup is reported
// as an error, never as a refusal that would end the delivery.
func TestPushDeliveryRefusal_UndecidableIsAnError(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// byIDOnly is set when the fault is in reading the push itself.
		byIDOnly bool
		breakIt  func(*testing.T, *Server)
	}{
		{"push lookup fails", true, func(_ *testing.T, s *Server) { s.pushStore = newFailingGetPushStore(s.pushStore) }},
		{"no push store", true, func(_ *testing.T, s *Server) { s.pushStore = nil }},
		{"crossing lookup fails", false, func(_ *testing.T, s *Server) {
			s.tenantCrossingStore = failingCrossingLookupStore{s.tenantCrossingStore}
		}},
		{"no crossing store", false, func(_ *testing.T, s *Server) { s.tenantCrossingStore = nil }},
		{"tenant path lookup fails", false, func(t *testing.T, s *Server) {
			s.tenantManager = tenant.NewManager(failingTenantPathStore{tenantStoreOf(t, s)}, nil)
		}},
		{"root tenant is ambiguous", false, func(t *testing.T, s *Server) {
			store := tenantStoreOf(t, s)
			seedLegacyTopLevelTenant(t, s, "second-top")
			s.tenantManager = tenant.NewManager(store, nil) // no cached root
		}},
		{"no tenant manager", false, func(_ *testing.T, s *Server) { s.tenantManager = nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := newPushRefusalServer(t)
			grantCrossing(t, server, refusalTestCaller, "msp-a")
			record := storeRefusalPush(t, server, business.PushCrossingBoundarySubject)
			// The server's own cleanup must see the parts it was built with.
			tenantManager := server.tenantManager
			t.Cleanup(func() { server.tenantManager = tenantManager })
			tt.breakIt(t, server)

			got, err := server.PushDeliveryRefusal(context.Background(), record.ID, "client-1")
			require.Error(t, err)
			assert.Empty(t, got)
			if tt.byIDOnly {
				return
			}
			got, err = server.PushRecordDeliveryRefusal(context.Background(), record, "client-1")
			require.Error(t, err)
			assert.Empty(t, got)
		})
	}
}

// TestHandleConfigPush_RecordsCrossingBoundary proves that an accepted push states
// whether its caller was subject to the crossing boundary.
func TestHandleConfigPush_RecordsCrossingBoundary(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		tenant string
		as     func(*http.Request) *http.Request
		want   business.PushCrossingBoundary
	}{
		{"root operator", testRootTenantID, func(r *http.Request) *http.Request {
			return asRootOperator(r, boundRootOperator(refusalTestCaller), nil)
		}, "subject"},
		{"tenant-scoped caller", "msp-a", func(r *http.Request) *http.Request {
			return withScopedPrincipal(r, "msp-a")
		}, "exempt"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cp := &syncedControlPlane{}
			server, _, _ := newPushBoundaryServer(t, cp)
			steward := registerActiveSteward(t, server.controllerService, "boundary-state", tt.tenant)
			cp.wg.Add(1)

			payload := pushPayloadFor(tt.tenant, "id:"+steward)
			rec := httptest.NewRecorder()
			server.handleConfigPush(rec, tt.as(newPushRequest(t, payload)))
			require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())

			pushes, err := server.pushStore.ListPushesByConfigID(context.Background(), payload.ConfigID, payload.TenantID)
			require.NoError(t, err)
			require.Len(t, pushes, 1)
			assert.Equal(t, tt.want, pushes[0].CrossingBoundary)
		})
	}
}

// A steward with no tenant cannot be judged, which is an error rather than a refusal.
func TestPushDeliveryRefusal_StewardWithoutTenantIsAnError(t *testing.T) {
	server := newPushRefusalServer(t)
	record := storeRefusalPush(t, server, business.PushCrossingBoundarySubject)

	got, err := server.PushRecordDeliveryRefusal(context.Background(), record, "")
	require.Error(t, err)
	assert.Empty(t, got)
}
