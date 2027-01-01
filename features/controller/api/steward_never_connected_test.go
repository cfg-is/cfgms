// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

var connectionUnknownReason = HealthReasonInfo{
	Component: "control_connection",
	Code:      "connection.unknown",
	Message:   "The steward has not reported why its control connection is not open.",
}

// seedRegisteredSteward adds a steward that registered and has not connected: an entry in
// server's registry, when attached, and its durable record.
func seedRegisteredSteward(t *testing.T, server *Server, st business.StewardStore, id, tenantID string, attached bool) {
	t.Helper()
	seedSteward(t, st, &business.StewardRecord{ID: id, TenantID: tenantID, Status: business.StewardStatusRegistered})
	if attached {
		require.NoError(t, server.controllerService.RegisterStewardWithAttributes(id, tenantID, "addr-"+id, "registered",
			map[string]string{"hostname": "host-" + id, "os": "linux"}))
	}
}

// resolveStewards is POST /api/v1/fleet/resolve with selector.
func resolveStewards(t *testing.T, server *Server, key, selector string) []StewardInfo {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/fleet/resolve",
		strings.NewReader(`{"selector":"`+selector+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", key)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp struct {
		Data []StewardInfo `json:"data"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	return resp.Data
}

func rowByID(rows []StewardInfo, id string) (StewardInfo, bool) {
	for _, row := range rows {
		if row.ID == id {
			return row, true
		}
	}
	return StewardInfo{}, false
}

// stewardOnEveryRoute returns the steward as each route that builds a StewardInfo shows
// it, keyed by the route. A route that does not list it has no entry.
func stewardOnEveryRoute(t *testing.T, server *Server, key, id string) map[string]StewardInfo {
	t.Helper()
	out := map[string]StewardInfo{}
	if code, got := getStewardJSON(t, server, key, id); code == http.StatusOK {
		out["get"] = got
	}
	for route, rows := range map[string][]StewardInfo{
		"list":     listedStewards(t, server, key, "?include_quarantined=true&include_deregistered=true"),
		"filtered": listedStewards(t, server, key, "?status=any"),
		"selector": listedStewards(t, server, key, "?q=all"),
		"resolve":  resolveStewards(t, server, key, "all"),
	} {
		if row, ok := rowByID(rows, id); ok {
			out[route] = row
		}
	}
	return out
}

func stewardReaderKey(t *testing.T, server *Server, tenantID string) string {
	t.Helper()
	return NewEphemeralTestKey(t, server, []string{"steward:read", "steward:list"}, tenantID, 5*time.Minute)
}

func assertNeverConnectedOnEveryRoute(t *testing.T, server *Server, st business.StewardStore, key, id string) {
	t.Helper()
	rec, err := st.GetSteward(context.Background(), id)
	require.NoError(t, err)

	shown := stewardOnEveryRoute(t, server, key, id)
	require.Len(t, shown, 5, "every route lists the steward")
	for route, got := range shown {
		assert.Equal(t, "registered", got.Status, route)
		assert.Equal(t, []HealthReasonInfo{connectionUnknownReason}, got.HealthReasons, route)
		if !assert.NotNil(t, got.NeverConnected, route) {
			continue
		}
		assert.WithinDuration(t, rec.RegisteredAt, got.NeverConnected.RegisteredAt, time.Second, route)
		assert.GreaterOrEqual(t, got.NeverConnected.WaitingSeconds, int64(0), route)
		assert.LessOrEqual(t, got.NeverConnected.WaitingSeconds, int64(time.Since(rec.RegisteredAt)/time.Second)+1, route)
		assert.Nil(t, got.NeverConnected.LastAttemptAt, route)
	}
}

func TestStewardNeverConnected_ShownOnEveryRoute(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	seedTenantTree(t, server)
	st := wireSharedStewardStore(t, server)
	seedRegisteredSteward(t, server, st, "nc-local", "msp-a", true)

	assertNeverConnectedOnEveryRoute(t, server, st, stewardReaderKey(t, server, "msp-a"), "nc-local")
}

// A steward that is not in this node's registry has its durable record only.
func TestStewardNeverConnected_PeerNode(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	seedTenantTree(t, server)
	st := wireSharedStewardStore(t, server)
	seedRegisteredSteward(t, server, st, "nc-peer", "msp-a", false)
	_, attached := server.controllerService.GetStewardInfo("nc-peer")
	require.False(t, attached, "precondition: no registry entry on this node")

	assertNeverConnectedOnEveryRoute(t, server, st, stewardReaderKey(t, server, "msp-a"), "nc-peer")
}

func TestStewardNeverConnected_NotShownForOtherStates(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	seedTenantTree(t, server)
	st := wireSharedStewardStore(t, server)
	ctx := context.Background()

	// Connected before; the second one was re-admitted afterwards.
	seedRegisteredSteward(t, server, st, "heard", "msp-a", true)
	require.NoError(t, st.UpdateHeartbeat(ctx, "heard", ""))
	seedRegisteredSteward(t, server, st, "readmitted", "msp-a", true)
	require.NoError(t, st.UpdateHeartbeat(ctx, "readmitted", ""))
	require.NoError(t, st.UpdateStewardStatus(ctx, "readmitted", business.StewardStatusActive))
	require.NoError(t, st.UpdateStewardStatus(ctx, "readmitted", business.StewardStatusRegistered))

	ids := []string{"heard", "readmitted"}
	// The durable status ends the state while this node's entry still says registered.
	for _, status := range []business.StewardStatus{
		business.StewardStatusLost, business.StewardStatusTampered, business.StewardStatusDeregistered,
	} {
		id := "nc-" + string(status)
		seedRegisteredSteward(t, server, st, id, "msp-a", true)
		require.NoError(t, st.UpdateStewardStatus(ctx, id, status))
		ids = append(ids, id)
	}

	// A quarantined registration waiting for approval has a registry entry and no record.
	require.NoError(t, server.controllerService.RegisterSteward("held", "msp-a", "addr-held", "quarantined"))
	ids = append(ids, "held")

	key := stewardReaderKey(t, server, "msp-a")
	for _, id := range ids {
		shown := stewardOnEveryRoute(t, server, key, id)
		assert.Contains(t, shown, "get", id)
		assert.Contains(t, shown, "list", id)
		for route, got := range shown {
			assert.Nil(t, got.NeverConnected, "%s on %s", id, route)
			assert.NotContains(t, got.HealthReasons, connectionUnknownReason, "%s on %s", id, route)
		}
	}
}

func TestStewardNeverConnected_ClearsOnAuthenticatedConnect(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	seedTenantTree(t, server)
	st := wireSharedStewardStore(t, server)
	seedRegisteredSteward(t, server, st, "nc-connects", "msp-a", true)
	key := stewardReaderKey(t, server, "msp-a")
	assertNeverConnectedOnEveryRoute(t, server, st, key, "nc-connects")

	server.controllerService.EnsureSteward("nc-connects", "", "active")

	shown := stewardOnEveryRoute(t, server, key, "nc-connects")
	require.Len(t, shown, 5)
	for route, got := range shown {
		assert.Equal(t, "active", got.Status, route)
		assert.Nil(t, got.NeverConnected, route)
		assert.Empty(t, got.HealthReasons, route)
	}
}

func TestStewardNeverConnected_OtherTenantSeesNothing(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	seedTenantTree(t, server)
	st := wireSharedStewardStore(t, server)
	seedRegisteredSteward(t, server, st, "nc-local", "msp-a", true)
	seedRegisteredSteward(t, server, st, "nc-peer", "msp-a", false)
	other := stewardReaderKey(t, server, "msp-b")

	for _, id := range []string{"nc-local", "nc-peer"} {
		code, _ := getStewardJSON(t, server, other, id)
		assert.Equal(t, http.StatusNotFound, code, id)
		assert.Empty(t, stewardOnEveryRoute(t, server, other, id), id)
	}
}

func TestSetNeverConnected(t *testing.T) {
	record := func(registeredAt time.Time) *business.StewardRecord {
		return &business.StewardRecord{Status: business.StewardStatusRegistered, RegisteredAt: registeredAt}
	}

	registeredAt := time.Now().Add(-2 * time.Hour)
	reported := HealthReasonInfo{Component: "disk", Code: "disk.low"}
	info := StewardInfo{Status: "registered", ConnectedAt: registeredAt, HealthReasons: []HealthReasonInfo{
		reported,
		{Component: controlplaneTypes.ComponentControlConnection, Code: "connection.other"},
	}}
	setNeverConnected(&info, record(registeredAt))
	require.NotNil(t, info.NeverConnected)
	assert.Equal(t, registeredAt, info.NeverConnected.RegisteredAt)
	assert.True(t, info.ConnectedAt.IsZero(), "a steward that never connected has no connection time")
	assert.InDelta(t, 7200, info.NeverConnected.WaitingSeconds, 60)
	assert.Equal(t, []HealthReasonInfo{reported, connectionUnknownReason}, info.HealthReasons)

	ahead := StewardInfo{Status: "registered"}
	setNeverConnected(&ahead, record(time.Now().Add(time.Hour)))
	require.NotNil(t, ahead.NeverConnected)
	assert.Zero(t, ahead.NeverConnected.WaitingSeconds, "a registration time ahead of this clock is not negative waiting")

	for _, tc := range []struct {
		status string
		rec    *business.StewardRecord
	}{
		{"quarantined", record(registeredAt)},
		{"active", record(registeredAt)},
		{"registered", nil},
	} {
		unchanged := StewardInfo{Status: tc.status}
		setNeverConnected(&unchanged, tc.rec)
		assert.Equal(t, StewardInfo{Status: tc.status}, unchanged, tc.status)
	}
}
