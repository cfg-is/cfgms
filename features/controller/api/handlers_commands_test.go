// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// setupCommandTestServer builds a real (non-mocked) server wired with a
// SQLite-backed CommandStore, for the GET /api/v1/commands/{id} and
// GET /api/v1/stewards/{id}/pending-deliveries tests.
func setupCommandTestServer(t *testing.T) (*Server, business.CommandStore) {
	t.Helper()
	server := setupTestServer(t)
	storageManager := pkgtesting.SetupTestStorage(t)
	commandStore := storageManager.GetCommandStore()
	require.NotNil(t, commandStore)
	server.SetCommandStore(commandStore)
	return server, commandStore
}

func newGetCommandRequest(t *testing.T, id string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/commands/"+id, nil)
	return mux.SetURLVars(req, map[string]string{"id": id})
}

func newPendingDeliveriesRequest(t *testing.T, stewardID string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/"+stewardID+"/pending-deliveries", nil)
	return mux.SetURLVars(req, map[string]string{"id": stewardID})
}

func createCommandRecord(t *testing.T, store business.CommandStore, id, stewardID, tenantID string) *business.CommandRecord {
	t.Helper()
	rec := &business.CommandRecord{
		ID:        id,
		Type:      "sync_config",
		StewardID: stewardID,
		TenantID:  tenantID,
		IssuedBy:  "test",
	}
	require.NoError(t, store.CreateCommandRecord(context.Background(), rec))
	return rec
}

// ---------------------------------------------------------------------------
// GET /api/v1/commands/{id}
// ---------------------------------------------------------------------------

func TestHandleGetCommandRecord_NilStoreSends503(t *testing.T) {
	server := setupTestServer(t) // commandStore is nil
	req := withScopedPrincipal(newGetCommandRequest(t, "cmd-does-not-matter"), "tenant-a")
	rec := httptest.NewRecorder()

	server.handleGetCommandRecord(rec, req)

	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestHandleGetCommandRecord_MissingPrincipal(t *testing.T) {
	server, _ := setupCommandTestServer(t)
	req := newGetCommandRequest(t, "cmd-1") // no principal injected
	rec := httptest.NewRecorder()

	server.handleGetCommandRecord(rec, req)

	require.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestHandleGetCommandRecord_UnknownID404(t *testing.T) {
	server, _ := setupCommandTestServer(t)
	req := withScopedPrincipal(newGetCommandRequest(t, "cmd-unknown"), "tenant-a")
	rec := httptest.NewRecorder()

	server.handleGetCommandRecord(rec, req)

	require.Equal(t, http.StatusNotFound, rec.Code)
}

func TestHandleGetCommandRecord_OwnTenantCanRead(t *testing.T) {
	server, store := setupCommandTestServer(t)
	rec := createCommandRecord(t, store, "cmd-own", "steward-a", "tenant-a")

	req := withScopedPrincipal(newGetCommandRequest(t, rec.ID), "tenant-a")
	w := httptest.NewRecorder()

	server.handleGetCommandRecord(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	var resp CommandRecordResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, "cmd-own", resp.ID)
	assert.Equal(t, "steward-a", resp.StewardID)
	assert.Equal(t, string(business.DeliveryStatusPending), resp.DeliveryStatus)
}

// TestHandleGetCommandRecord_ShowsTheReissueDetail: a command signed in the floor
// form for a steward that then declared current is rejected with its own detail,
// and the response shows it under delivery_detail.
func TestHandleGetCommandRecord_ShowsTheReissueDetail(t *testing.T) {
	server, store := setupCommandTestServer(t)
	rec := createCommandRecord(t, store, "cmd-floor-form", "steward-a", "tenant-a")
	ctx := context.Background()
	require.NoError(t, store.UpdateDeliveryStatus(ctx, rec.ID, business.DeliveryStatusDelivered, ""))
	require.NoError(t, store.UpdateDeliveryStatus(ctx, rec.ID, business.DeliveryStatusRejected,
		business.DeliveryDetailSigningFormRefusedReissue))

	w := httptest.NewRecorder()
	server.handleGetCommandRecord(w, withScopedPrincipal(newGetCommandRequest(t, rec.ID), "tenant-a"))

	require.Equal(t, http.StatusOK, w.Code)
	var raw map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &raw))
	assert.Equal(t, string(business.DeliveryStatusRejected), raw["delivery_status"])
	assert.Equal(t, "signing_form_refused_reissue", raw["delivery_detail"])
}

// TestHandleGetCommandRecord_ShowsTheUnsupportedTypeDetail: a pending row whose
// command type the steward does not support ends rejected with its own detail,
// and the response shows it under delivery_detail.
func TestHandleGetCommandRecord_ShowsTheUnsupportedTypeDetail(t *testing.T) {
	server, store := setupCommandTestServer(t)
	rec := createCommandRecord(t, store, "cmd-unsupported", "steward-a", "tenant-a")
	require.NoError(t, store.UpdateDeliveryStatus(context.Background(), rec.ID, business.DeliveryStatusRejected,
		business.DeliveryDetailCommandTypeUnsupportedByPeer))

	w := httptest.NewRecorder()
	server.handleGetCommandRecord(w, withScopedPrincipal(newGetCommandRequest(t, rec.ID), "tenant-a"))

	require.Equal(t, http.StatusOK, w.Code)
	var raw map[string]interface{}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &raw))
	assert.Equal(t, string(business.DeliveryStatusRejected), raw["delivery_status"])
	assert.Equal(t, "command_type_unsupported_by_peer", raw["delivery_detail"])
}

// TestHandleGetCommandRecord_CrossTenantReturn404 is the required cross-tenant
// isolation test for delivery-record reads by command ID (Issue #3757 AC: "a
// caller from tenant A cannot read a delivery record belonging to tenant B").
// 404, not 403, so the response cannot be used as an existence oracle for
// command IDs belonging to another tenant.
func TestHandleGetCommandRecord_CrossTenantReturn404(t *testing.T) {
	server, store := setupCommandTestServer(t)
	rec := createCommandRecord(t, store, "cmd-tenant-b", "steward-b", "tenant-b")

	req := withScopedPrincipal(newGetCommandRequest(t, rec.ID), "tenant-a")
	w := httptest.NewRecorder()

	server.handleGetCommandRecord(w, req)

	require.Equal(t, http.StatusNotFound, w.Code,
		"tenant-a caller must not be able to read tenant-b's delivery record")
}

func TestHandleGetCommandRecord_AdminCanReadAnyTenant(t *testing.T) {
	server, store := setupCommandTestServer(t)
	rec := createCommandRecord(t, store, "cmd-admin-read", "steward-c", "tenant-c")

	req := withAdminPrincipal(newGetCommandRequest(t, rec.ID))
	w := httptest.NewRecorder()

	server.handleGetCommandRecord(w, req)

	require.Equal(t, http.StatusOK, w.Code)
}

func TestHandleGetCommandRecord_RouteRegistered(t *testing.T) {
	server := setupTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/commands/some-id", nil)
	rec := httptest.NewRecorder()

	server.router.ServeHTTP(rec, req)

	// No API key supplied → 401, not 404. Route exists.
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

// ---------------------------------------------------------------------------
// GET /api/v1/stewards/{id}/pending-deliveries
// ---------------------------------------------------------------------------

// createCommandTestTenant stores tenantID as a tenant directly below root: the
// pending-deliveries read needs the steward's tenant in the hierarchy.
func createCommandTestTenant(t *testing.T, server *Server, tenantID string) {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, ensureTestRootTenant(ctx, server.tenantManager))
	_, err := server.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: tenantID, ParentID: testRootTenantID})
	require.NoError(t, err)
}

func TestHandleListPendingDeliveries_NilStoreSends503(t *testing.T) {
	server := setupTestServer(t)
	req := withScopedPrincipal(newPendingDeliveriesRequest(t, "steward-x"), "tenant-a")
	rec := httptest.NewRecorder()

	server.handleListPendingDeliveries(rec, req)

	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestHandleListPendingDeliveries_UnknownStewardReturns404(t *testing.T) {
	server, _ := setupCommandTestServer(t)
	req := withScopedPrincipal(newPendingDeliveriesRequest(t, "steward-unknown"), "tenant-a")
	rec := httptest.NewRecorder()

	server.handleListPendingDeliveries(rec, req)

	require.Equal(t, http.StatusNotFound, rec.Code)
}

func TestHandleListPendingDeliveries_OwnTenantCanRead(t *testing.T) {
	server, store := setupCommandTestServer(t)
	createCommandTestTenant(t, server, "tenant-a")
	stewardID := registerActiveSteward(t, server.controllerService, "pending-dna-a", "tenant-a")
	createCommandRecord(t, store, "cmd-pd-1", stewardID, "tenant-a")
	createCommandRecord(t, store, "cmd-pd-2", stewardID, "tenant-a")

	req := withScopedPrincipal(newPendingDeliveriesRequest(t, stewardID), "tenant-a")
	w := httptest.NewRecorder()

	server.handleListPendingDeliveries(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	var resp PendingDeliveriesResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, stewardID, resp.StewardID)
	assert.Len(t, resp.Deliveries, 2)
}

// TestHandleListPendingDeliveries_CrossTenantReturn404 is the required
// cross-tenant isolation test for delivery-record reads by steward ID (Issue
// #3757 AC: "a caller from tenant A cannot read a delivery record belonging to
// tenant B ... by steward ID"). The steward belongs to tenant-b; a tenant-a
// caller must not be able to enumerate its pending deliveries.
func TestHandleListPendingDeliveries_CrossTenantReturn404(t *testing.T) {
	server, store := setupCommandTestServer(t)
	stewardID := registerActiveSteward(t, server.controllerService, "pending-dna-b", "tenant-b")
	createCommandRecord(t, store, "cmd-pd-cross", stewardID, "tenant-b")

	req := withScopedPrincipal(newPendingDeliveriesRequest(t, stewardID), "tenant-a")
	w := httptest.NewRecorder()

	server.handleListPendingDeliveries(w, req)

	require.Equal(t, http.StatusNotFound, w.Code,
		"tenant-a caller must not be able to list tenant-b steward's pending deliveries")
}

// TestHandleListPendingDeliveries_ExcludesRecordsFromPreviousTenant covers the
// gap the steward-move path opens (POST /api/v1/stewards/{id}/move, Issue
// #2341). Authorizing on the steward's CURRENT tenant is not enough: rows
// written while the steward lived in tenant-b keep tenant_id "tenant-b" but stay
// attached to the same steward_id, and CommandRecordResponse carries tenant_id
// and issued_by — so returning them would disclose the previous tenant's path
// and its operator across an MSP boundary.
func TestHandleListPendingDeliveries_ExcludesRecordsFromPreviousTenant(t *testing.T) {
	server, store := setupCommandTestServer(t)
	createCommandTestTenant(t, server, "tenant-a")
	stewardID := registerActiveSteward(t, server.controllerService, "pending-dna-moved", "tenant-a")
	// Written before the move, under the steward's previous tenant.
	createCommandRecord(t, store, "cmd-pd-previous", stewardID, "tenant-b")
	// Written after the move, under the steward's current tenant.
	createCommandRecord(t, store, "cmd-pd-current", stewardID, "tenant-a")

	req := withScopedPrincipal(newPendingDeliveriesRequest(t, stewardID), "tenant-a")
	w := httptest.NewRecorder()

	server.handleListPendingDeliveries(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	var resp PendingDeliveriesResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Len(t, resp.Deliveries, 1,
		"a record stamped with the steward's previous tenant must not be returned")
	assert.Equal(t, "cmd-pd-current", resp.Deliveries[0].ID)
	assert.Equal(t, "tenant-a", resp.Deliveries[0].TenantID)
}

// TestHandleListPendingDeliveries_AdminSeesOnlyStewardTenantChain proves the
// tenant filter is anchored to the steward, not to the caller: an unscoped mTLS
// admin (callerTenant "") still does not get another tenant's record back just
// because it happens to share a steward_id.
func TestHandleListPendingDeliveries_AdminSeesOnlyStewardTenantChain(t *testing.T) {
	server, store := setupCommandTestServer(t)
	createCommandTestTenant(t, server, "tenant-a")
	stewardID := registerActiveSteward(t, server.controllerService, "pending-dna-admin-scope", "tenant-a")
	createCommandRecord(t, store, "cmd-pd-admin-current", stewardID, "tenant-a")
	createCommandRecord(t, store, "cmd-pd-admin-foreign", stewardID, "tenant-b")

	req := withAdminPrincipal(newPendingDeliveriesRequest(t, stewardID))
	w := httptest.NewRecorder()

	server.handleListPendingDeliveries(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	var resp PendingDeliveriesResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Len(t, resp.Deliveries, 1)
	assert.Equal(t, "cmd-pd-admin-current", resp.Deliveries[0].ID)
}

// TestHandleListPendingDeliveries_IncludesAncestorTenantRecords proves the
// tenant filter does not break subtree fan-out: handleConfigPush stamps each
// delivery row with the config's tenant, which for a push aimed at a tenant
// subtree is an ancestor of the targeted steward's own tenant. Those rows are
// legitimately owed to the steward and must still drain.
func TestHandleListPendingDeliveries_IncludesAncestorTenantRecords(t *testing.T) {
	server, store := setupCommandTestServer(t)
	seedTenantTree(t, server)
	stewardID := registerActiveSteward(t, server.controllerService, "pending-dna-subtree", "client-1")
	createCommandRecord(t, store, "cmd-pd-subtree-own", stewardID, "client-1")
	createCommandRecord(t, store, "cmd-pd-subtree-parent", stewardID, "msp-a")
	createCommandRecord(t, store, "cmd-pd-subtree-sibling", stewardID, "msp-b")

	req := withScopedPrincipal(newPendingDeliveriesRequest(t, stewardID), "msp-a")
	w := httptest.NewRecorder()

	server.handleListPendingDeliveries(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	var resp PendingDeliveriesResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))

	ids := make([]string, 0, len(resp.Deliveries))
	for _, d := range resp.Deliveries {
		ids = append(ids, d.ID)
	}
	assert.ElementsMatch(t, []string{"cmd-pd-subtree-own", "cmd-pd-subtree-parent"}, ids,
		"own and ancestor tenants drain; a sibling tenant's row never does")
}

// A caller of the client tenant may read the steward but not its MSP's records: the
// list shows it what GET /api/v1/commands/{id} would, never the MSP operator's ID.
func TestHandleListPendingDeliveries_ClientCallerIsNotShownAncestorRecords(t *testing.T) {
	server, store := setupCommandTestServer(t)
	seedTenantTree(t, server)
	stewardID := registerActiveSteward(t, server.controllerService, "pending-dna-client-caller", "client-1")
	createCommandRecord(t, store, "cmd-pd-client-own", stewardID, "client-1")
	createCommandRecord(t, store, "cmd-pd-client-msp", stewardID, "msp-a")

	w := httptest.NewRecorder()
	server.handleListPendingDeliveries(w, withScopedPrincipal(newPendingDeliveriesRequest(t, stewardID), "client-1"))

	require.Equal(t, http.StatusOK, w.Code)
	var resp PendingDeliveriesResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	require.Len(t, resp.Deliveries, 1)
	assert.Equal(t, "cmd-pd-client-own", resp.Deliveries[0].ID)
	assert.NotContains(t, w.Body.String(), "msp-a")
}

// A steward whose tenant is not in the hierarchy has no known ancestors: the read
// fails rather than answering for the steward's own tenant alone.
func TestHandleListPendingDeliveries_FailedHierarchyLookupReturns500(t *testing.T) {
	server, store := setupCommandTestServer(t)
	stewardID := registerActiveSteward(t, server.controllerService, "pending-dna-no-hierarchy", "tenant-gone")
	createCommandRecord(t, store, "cmd-pd-no-hierarchy", stewardID, "tenant-gone")

	w := httptest.NewRecorder()
	server.handleListPendingDeliveries(w, withAdminPrincipal(newPendingDeliveriesRequest(t, stewardID)))

	require.Equal(t, http.StatusInternalServerError, w.Code)
	assert.NotContains(t, w.Body.String(), "cmd-pd-no-hierarchy")
}

func TestHandleListPendingDeliveries_AdminCanReadAnyTenant(t *testing.T) {
	server, store := setupCommandTestServer(t)
	createCommandTestTenant(t, server, "tenant-c")
	stewardID := registerActiveSteward(t, server.controllerService, "pending-dna-admin", "tenant-c")
	createCommandRecord(t, store, "cmd-pd-admin", stewardID, "tenant-c")

	req := withAdminPrincipal(newPendingDeliveriesRequest(t, stewardID))
	w := httptest.NewRecorder()

	server.handleListPendingDeliveries(w, req)

	require.Equal(t, http.StatusOK, w.Code)
}

func TestHandleListPendingDeliveries_RouteRegistered(t *testing.T) {
	server := setupTestServer(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/some-id/pending-deliveries", nil)
	rec := httptest.NewRecorder()

	server.router.ServeHTTP(rec, req)

	// No API key supplied → 401, not 404. Route exists.
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}
