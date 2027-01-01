// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ── handleFleetHealth ─────────────────────────────────────────────────────────

func getFleetHealth(server *Server) *httptest.ResponseRecorder {
	req := withTenant(httptest.NewRequest(http.MethodGet, "/api/v1/fleet/health", nil), "")
	rec := httptest.NewRecorder()
	server.handleFleetHealth(rec, req)
	return rec
}

func getFleetHealthWithTenant(server *Server, tenantID string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/fleet/health", nil)
	req = req.WithContext(withCallerTenant(req.Context(), tenantID))
	rec := httptest.NewRecorder()
	server.handleFleetHealth(rec, req)
	return rec
}

// fleetHealthData mirrors FleetHealthResponse for test unmarshaling.
type fleetHealthData struct {
	Healthy     int `json:"healthy"`
	Degraded    int `json:"degraded"`
	Unreachable int `json:"unreachable"`
}

func extractFleetHealth(t *testing.T, rec *httptest.ResponseRecorder) fleetHealthData {
	t.Helper()
	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	raw, err := json.Marshal(resp.Data)
	require.NoError(t, err)
	var h fleetHealthData
	require.NoError(t, json.Unmarshal(raw, &h))
	return h
}

func TestHandleFleetHealth_EmptyFleet_ReturnsZeroCounts(t *testing.T) {
	server := setupTestServer(t)
	server.fleetQuery = seededFleetQuery()

	rec := getFleetHealth(server)
	require.Equal(t, http.StatusOK, rec.Code)

	h := extractFleetHealth(t, rec)
	assert.Equal(t, 0, h.Healthy)
	assert.Equal(t, 0, h.Degraded)
	assert.Equal(t, 0, h.Unreachable)
}

func TestHandleFleetHealth_ClassifiesByStatusAndHeartbeat(t *testing.T) {
	now := time.Now()
	server := setupTestServer(t)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{
		stewards: []fleet.StewardData{
			// healthy: active + heartbeat within DegradedHeartbeatAge (5 min)
			{ID: "s1", TenantID: "t", Status: "active", LastHeartbeat: now.Add(-1 * time.Minute)},
			{ID: "s2", TenantID: "t", Status: "active", LastHeartbeat: now.Add(-4 * time.Minute)},
			// degraded: active + heartbeat older than DegradedHeartbeatAge
			{ID: "s3", TenantID: "t", Status: "active", LastHeartbeat: now.Add(-6 * time.Minute)},
			{ID: "s4", TenantID: "t", Status: "active", LastHeartbeat: now.Add(-30 * time.Minute)},
			// unreachable: lost
			{ID: "s5", TenantID: "t", Status: "lost", LastHeartbeat: now.Add(-2 * time.Hour)},
			// not counted: other lifecycle states
			{ID: "s6", TenantID: "t", Status: "registered", LastHeartbeat: time.Time{}},
			{ID: "s7", TenantID: "t", Status: "archived", LastHeartbeat: now.Add(-24 * time.Hour)},
			{ID: "s8", TenantID: "t", Status: "deregistered", LastHeartbeat: now.Add(-48 * time.Hour)},
		},
	})

	rec := getFleetHealth(server)
	require.Equal(t, http.StatusOK, rec.Code)

	h := extractFleetHealth(t, rec)
	assert.Equal(t, 2, h.Healthy, "2 active stewards with fresh heartbeats")
	assert.Equal(t, 2, h.Degraded, "2 active stewards with stale heartbeats")
	assert.Equal(t, 1, h.Unreachable, "1 lost steward")
}

// TestHandleFleetHealth_TenantIsolation is the REQUIRED acceptance-criteria test:
// a caller scoped to tenant-a must never see tenant-b counts in the aggregate.
func TestHandleFleetHealth_TenantIsolation(t *testing.T) {
	now := time.Now()
	server := setupTestServer(t)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{
		stewards: []fleet.StewardData{
			// tenant-a stewards (caller's tenant — must appear)
			{ID: "ta-1", TenantID: "tenant-a", Status: "active", LastHeartbeat: now.Add(-1 * time.Minute)},
			{ID: "ta-2", TenantID: "tenant-a", Status: "active", LastHeartbeat: now.Add(-2 * time.Minute)},
			// tenant-b stewards (different tenant — must NOT appear)
			{ID: "tb-1", TenantID: "tenant-b", Status: "active", LastHeartbeat: now.Add(-1 * time.Minute)},
			{ID: "tb-2", TenantID: "tenant-b", Status: "lost", LastHeartbeat: now.Add(-2 * time.Hour)},
		},
	})

	rec := getFleetHealthWithTenant(server, "tenant-a")
	require.Equal(t, http.StatusOK, rec.Code)

	h := extractFleetHealth(t, rec)
	assert.Equal(t, 2, h.Healthy, "tenant-a must only see its own 2 healthy stewards")
	assert.Equal(t, 0, h.Degraded)
	assert.Equal(t, 0, h.Unreachable, "tenant-b lost steward must not appear in tenant-a response")
}

// TestHandleFleetHealth_SubtreeIncludesDescendants verifies that a caller scoped
// to an ancestor tenant also sees stewards in descendant tenants.
func TestHandleFleetHealth_SubtreeIncludesDescendants(t *testing.T) {
	t.Parallel()
	now := time.Now()
	server := setupTestServer(t)
	seedTenantTree(t, server)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{
		stewards: []fleet.StewardData{
			{ID: "s-root", TenantID: "msp-a", Status: "active", LastHeartbeat: now.Add(-1 * time.Minute)},
			{ID: "s-child", TenantID: "client-1", Status: "active", LastHeartbeat: now.Add(-1 * time.Minute)},
			{ID: "s-other", TenantID: "msp-b", Status: "active", LastHeartbeat: now.Add(-1 * time.Minute)},
		},
	})

	rec := getFleetHealthWithTenant(server, "msp-a")
	require.Equal(t, http.StatusOK, rec.Code)

	h := extractFleetHealth(t, rec)
	assert.Equal(t, 2, h.Healthy, "msp-a parent must see its own steward and child tenant's steward")
	assert.Equal(t, 0, h.Degraded)
	assert.Equal(t, 0, h.Unreachable)
}

// TestHandleFleetHealth_AdminSeesFull verifies that an unauthenticated (admin mTLS)
// caller with no tenant in context sees the full fleet.
func TestHandleFleetHealth_AdminSeesFull(t *testing.T) {
	now := time.Now()
	server := setupTestServer(t)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{
		stewards: []fleet.StewardData{
			{ID: "s1", TenantID: "tenant-a", Status: "active", LastHeartbeat: now.Add(-1 * time.Minute)},
			{ID: "s2", TenantID: "tenant-b", Status: "lost", LastHeartbeat: now.Add(-2 * time.Hour)},
		},
	})

	rec := getFleetHealth(server) // no tenant in context = admin
	require.Equal(t, http.StatusOK, rec.Code)

	h := extractFleetHealth(t, rec)
	assert.Equal(t, 1, h.Healthy)
	assert.Equal(t, 0, h.Degraded)
	assert.Equal(t, 1, h.Unreachable)
}

func TestHandleFleetHealth_FleetQueryError_Returns500(t *testing.T) {
	server := setupTestServer(t)
	server.fleetQuery = &failingFleetQuery{}

	rec := getFleetHealth(server)
	require.Equal(t, http.StatusInternalServerError, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "INTERNAL_ERROR", resp.Error.Code)
}

// controlCharFleetQuery is a real implementation of fleet.FleetQuery that always
// fails with a caller-configured error, used to prove a control-character payload
// in that error cannot reach the logger unsanitized (Issue #4073 site 2).
type controlCharFleetQuery struct {
	err error
}

func (f *controlCharFleetQuery) Search(_ context.Context, _ fleet.Filter) ([]fleet.StewardResult, error) {
	return nil, f.err
}

func (f *controlCharFleetQuery) Resolve(ctx context.Context, filter fleet.Filter) (fleet.Selection, error) {
	stewards, err := f.Search(ctx, filter)
	return fleet.Selection{Stewards: stewards}, err
}

func (f *controlCharFleetQuery) Count(_ context.Context, _ fleet.Filter) (int, error) {
	return 0, f.err
}

// TestHandleFleetHealth_FleetQueryError_SanitizesErrorLog guards Issue #4073
// site 2: handleFleetHealth logged "error", err bare from s.fleetQuery.Search.
// This must fail if the sanitization is ever reverted.
func TestHandleFleetHealth_FleetQueryError_SanitizesErrorLog(t *testing.T) {
	// Injected at construction, not assigned onto a running server -- see the
	// note in handlers_audit_test.go's equivalent test.
	capLogger := &capturingLogger{}
	server := setupTestServerWithLogger(t, capLogger)
	const ctrlPayload = "fleet query failure\nInjected: fake log line\rtrailer"
	server.fleetQuery = &controlCharFleetQuery{err: errors.New(ctrlPayload)}

	rec := getFleetHealth(server)
	require.Equal(t, http.StatusInternalServerError, rec.Code)

	errorValues := capLogger.loggedValuesForKey("error")
	require.NotEmpty(t, errorValues, "expected the error log call to have fired")
	for _, v := range errorValues {
		assert.NotContains(t, v, "\n", "raw newline from the fleet query error reached the logger unsanitized")
		assert.NotContains(t, v, "\r", "raw carriage return from the fleet query error reached the logger unsanitized")
	}
}

// TestSilentSteward_LostInEveryFleetView: a steward that goes silent while the node that
// serves it keeps running is lost in its durable record only. The list, the detail, the
// fleet health counts and a selector all show it lost, and active again after contact.
// The real service and steward store are read through the server's own fleet query.
func TestSilentSteward_LostInEveryFleetView(t *testing.T) {
	t.Parallel()
	contacts := map[string]func(server *Server, id string){
		"heartbeat": func(server *Server, id string) {
			require.True(t, server.controllerService.RecordHeartbeat(id, "v1.0", time.Now()))
		},
		"connect": func(server *Server, id string) { server.controllerService.EnsureSteward(id, "", "active") },
	}
	for name, contact := range contacts {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			server := setupTestServer(t)
			seedTenantTree(t, server)
			st := wireSharedStewardStore(t, server)
			id := registerTestStewardWithDNA(t, server, map[string]string{"hostname": "h-silent", "os": "linux"}, "msp-a")
			seedSteward(t, st, &business.StewardRecord{ID: id, TenantID: "msp-a", Status: business.StewardStatusRegistered})
			server.controllerService.EnsureSteward(id, "", "active")
			key := NewEphemeralTestKey(t, server, []string{"steward:read", "steward:list"}, "msp-a", 5*time.Minute)

			assertStatus := func(want string, health fleetHealthData) {
				t.Helper()
				code, detail := getStewardJSON(t, server, key, id)
				require.Equal(t, http.StatusOK, code)
				assert.Equal(t, want, detail.Status, "detail")
				assert.Equal(t, map[string]string{id: want}, listedStatuses(t, server, key, ""), "list")
				assert.Equal(t, map[string]string{id: want}, statusByID(rootListedStewards(t, server)), "list of a root caller")
				assert.Equal(t, map[string]string{id: want}, listedStatuses(t, server, key, "?q=name:h-silent"), "list with a selector")
				for query, status := range map[string]string{
					"?status=active": "active", "?status=online": "active",
					"?status=lost": "lost", "?status=offline": "lost",
					"?status=registered": "registered", "?status=any": want,
				} {
					rows := map[string]string{}
					if status == want {
						rows[id] = want
					}
					assert.Equal(t, rows, listedStatuses(t, server, key, query), query)
				}
				assert.Equal(t, health, extractFleetHealth(t, getFleetHealthWithTenant(server, "msp-a")), "fleet health")
				info, ok := server.fleetStewardInfo(context.Background(), id)
				require.True(t, ok)
				assert.Equal(t, want, info.Status, "compliance connection_status")
				matched, err := server.fleetQuery.Count(ctx, fleet.Filter{Status: want})
				require.NoError(t, err)
				assert.Equal(t, 1, matched, "fleet query for status %s", want)
			}
			assertStatus("active", fleetHealthData{Healthy: 1})

			// The write of the heartbeat monitor: the record only.
			moved, err := st.TransitionStewardStatus(ctx, id, business.StewardStatusLost,
				business.StewardStatusRegistered, business.StewardStatusActive)
			require.NoError(t, err)
			require.True(t, moved)
			assertStatus("lost", fleetHealthData{Unreachable: 1})

			contact(server, id)
			assertStatus("active", fleetHealthData{Healthy: 1})
		})
	}
}

// TestLateLostRecord_KeepsServedStewardActive: a lost that another node wrote before this
// node's latest heartbeat does not hide the steward in the list, the detail or its
// compliance: each passes the entry's last contact.
func TestLateLostRecord_KeepsServedStewardActive(t *testing.T) {
	ctx := context.Background()
	server := setupTestServer(t)
	seedTenantTree(t, server)
	st := wireSharedStewardStore(t, server)
	id := registerTestStewardWithDNA(t, server, map[string]string{"hostname": "h-moved", "os": "linux"}, "msp-a")
	seedSteward(t, st, &business.StewardRecord{ID: id, TenantID: "msp-a", Status: business.StewardStatusActive})
	require.True(t, server.controllerService.RecordHeartbeat(id, "v1.0", time.Now()))
	moved, err := st.TransitionStewardStatus(ctx, id, business.StewardStatusLost, business.StewardStatusActive)
	require.NoError(t, err)
	require.True(t, moved)
	rec, err := st.GetSteward(ctx, id)
	require.NoError(t, err)
	waitPast(t, rec.LastSeen)

	// Within the store write interval: the record stays lost.
	require.True(t, server.controllerService.RecordHeartbeat(id, "v1.0", time.Now()))

	rec, err = st.GetSteward(ctx, id)
	require.NoError(t, err)
	require.Equal(t, business.StewardStatusLost, rec.Status, "precondition: the heartbeat was not written")
	key := NewEphemeralTestKey(t, server, []string{"steward:read", "steward:list"}, "msp-a", 5*time.Minute)
	code, detail := getStewardJSON(t, server, key, id)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, "active", detail.Status, "detail")
	assert.Equal(t, map[string]string{id: "active"}, listedStatuses(t, server, key, ""), "list")
	assert.Equal(t, map[string]string{id: "active"}, statusByID(rootListedStewards(t, server)), "list of a root caller")
	info, ok := server.fleetStewardInfo(context.Background(), id)
	require.True(t, ok)
	assert.Equal(t, "active", info.Status, "compliance")
}

// peerServedSteward is a steward that a peer node serves: this server has its record in the
// shared store and, when loaded, the entry of a start before the peer's heartbeats.
type peerServedSteward struct {
	server *Server
	store  business.StewardStore
	id     string
	key    string
	dbPath string
}

// newPeerServedSteward registers the steward an hour ago and records a heartbeat, both
// through a peer node, with this server not serving it.
func newPeerServedSteward(t *testing.T, loaded bool) *peerServedSteward {
	t.Helper()
	p := &peerServedSteward{server: setupTestServer(t), id: "s-peer", dbPath: filepath.Join(t.TempDir(), "stewards.db")}
	seedTenantTree(t, p.server)
	st := newTestSQLiteStewardStoreAt(t, p.dbPath)
	p.store = st
	p.server.SetStewardStore(st)
	p.server.controllerService.SetStewardStore(st)
	p.key = NewEphemeralTestKey(t, p.server, []string{"steward:read", "steward:list"}, "msp-a", 5*time.Minute)

	seedSteward(t, st, &business.StewardRecord{ID: p.id, TenantID: "msp-a", Status: business.StewardStatusActive})
	p.setRecordTime(t, "registered_at", time.Hour)
	if loaded {
		require.NoError(t, p.server.controllerService.LoadFromStorage(context.Background()))
	}
	_, known := p.server.controllerService.GetStewardInfo(p.id)
	require.Equal(t, loaded, known)
	require.NoError(t, st.UpdateHeartbeat(context.Background(), p.id, "v1.0"))
	return p
}

// setRecordTime moves a time column of the steward's record to age ago. The store stamps
// these columns itself, so an old value can only be made in its database.
func (p *peerServedSteward) setRecordTime(t *testing.T, column string, age time.Duration) {
	t.Helper()
	db, err := sql.Open("sqlite", p.dbPath)
	require.NoError(t, err)
	defer func() { _ = db.Close() }()
	res, err := db.Exec("UPDATE stewards SET "+column+" = ? WHERE id = ?", time.Now().Add(-age).UTC().Format(time.RFC3339Nano), p.id)
	require.NoError(t, err)
	n, err := res.RowsAffected()
	require.NoError(t, err)
	require.EqualValues(t, 1, n)
}

// recordHeartbeatAge makes the last heartbeat in the record age old and returns its time.
func (p *peerServedSteward) recordHeartbeatAge(t *testing.T, age time.Duration) time.Time {
	t.Helper()
	p.setRecordTime(t, "last_heartbeat_at", age)
	rec, err := p.store.GetSteward(context.Background(), p.id)
	require.NoError(t, err)
	return rec.LastHeartbeatAt
}

// TestPeerServedSteward_HeartbeatTimeFromRecord: a node that does not serve a steward,
// with no entry for it or with an old one, reports the last heartbeat in its record: in
// the fleet health buckets, the list, the detail and the fleet query that osquery results
// and selectors read.
func TestPeerServedSteward_HeartbeatTimeFromRecord(t *testing.T) {
	t.Parallel()
	for name, loaded := range map[string]bool{"no entry": false, "old entry": true} {
		t.Run(name, func(t *testing.T) {
			p := newPeerServedSteward(t, loaded)
			assertTimes := func(want time.Time, health fleetHealthData) {
				t.Helper()
				assert.Equal(t, health, extractFleetHealth(t, getFleetHealthWithTenant(p.server, "msp-a")), "fleet health")
				code, detail := getStewardJSON(t, p.server, p.key, p.id)
				require.Equal(t, http.StatusOK, code)
				assert.True(t, detail.LastSeen.Equal(want), "detail last_seen %v, want %v", detail.LastSeen, want)
				for _, query := range []string{"", "?q=id:" + p.id} {
					listed := listedStewards(t, p.server, p.key, query)
					require.Len(t, listed, 1)
					assert.True(t, listed[0].LastSeen.Equal(want), "list%s last_seen %v, want %v", query, listed[0].LastSeen, want)
				}
				listed := rootListedStewards(t, p.server)
				require.Len(t, listed, 1)
				assert.True(t, listed[0].LastSeen.Equal(want), "list of a root caller: last_seen %v, want %v", listed[0].LastSeen, want)
				results, err := p.server.fleetQuery.Search(context.Background(), fleet.Filter{DeviceID: p.id})
				require.NoError(t, err)
				require.Len(t, results, 1)
				assert.True(t, results[0].LastHeartbeat.Equal(want), "fleet query")
			}
			assertTimes(p.recordHeartbeatAge(t, 20*time.Second), fleetHealthData{Healthy: 1})
			beat := p.recordHeartbeatAge(t, 6*time.Minute)
			assertTimes(beat, fleetHealthData{Degraded: 1})

			// The time of loss is not shown as the last heartbeat.
			moved, err := p.store.TransitionStewardStatus(context.Background(), p.id, business.StewardStatusLost, business.StewardStatusActive)
			require.NoError(t, err)
			require.True(t, moved)
			assertTimes(beat, fleetHealthData{Unreachable: 1})
		})
	}
}

// TestStewardWithoutHeartbeat_ListAndDetailAgree: a steward that has sent no heartbeat
// shows its registration in the list and in the detail, also after a change of status.
func TestStewardWithoutHeartbeat_ListAndDetailAgree(t *testing.T) {
	p := newPeerServedSteward(t, false)
	const id = "s-never"
	seedSteward(t, p.store, &business.StewardRecord{ID: id, TenantID: "msp-a", Status: business.StewardStatusRegistered})
	rec, err := p.store.GetSteward(context.Background(), id)
	require.NoError(t, err)
	waitPast(t, rec.LastSeen)
	_, err = p.store.TransitionStewardStatus(context.Background(), id, business.StewardStatusLost, business.StewardStatusRegistered)
	require.NoError(t, err)

	code, detail := getStewardJSON(t, p.server, p.key, id)
	require.Equal(t, http.StatusOK, code)
	listed := listedStewards(t, p.server, p.key, "?q=id:"+id)
	require.Len(t, listed, 1)
	assert.True(t, detail.LastSeen.Equal(rec.RegisteredAt), "detail %v, registered %v", detail.LastSeen, rec.RegisteredAt)
	assert.True(t, listed[0].LastSeen.Equal(rec.RegisteredAt), "list %v, registered %v", listed[0].LastSeen, rec.RegisteredAt)
}

// waitPast returns once the clock is past at.
func waitPast(t *testing.T, at time.Time) {
	t.Helper()
	require.Eventually(t, func() bool { return time.Now().After(at) }, 5*time.Second, time.Millisecond)
}

// listedStatuses returns the status of each steward GET /api/v1/stewards lists, by ID.
func listedStatuses(t *testing.T, server *Server, key, query string) map[string]string {
	t.Helper()
	return statusByID(listedStewards(t, server, key, query))
}

// statusByID returns the status of each listed steward, by ID.
func statusByID(listed []StewardInfo) map[string]string {
	out := make(map[string]string, len(listed))
	for _, s := range listed {
		out[s.ID] = s.Status
	}
	return out
}

// listedStewards returns the rows of GET /api/v1/stewards for a tenant's API key. The
// fleet query answers a query with q or a filter, unfilteredStewardList any other.
func listedStewards(t *testing.T, server *Server, key, query string) []StewardInfo {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards"+query, nil)
	req.Header.Set("X-API-Key", key)
	return stewardRows(t, server.router, req)
}

// rootListedStewards returns the rows of GET /api/v1/stewards for a root caller with no
// query parameter. unfilteredStewardList answers it, not the fleet query.
func rootListedStewards(t *testing.T, server *Server) []StewardInfo {
	t.Helper()
	req := withTenant(httptest.NewRequest(http.MethodGet, "/api/v1/stewards", nil), "")
	return stewardRows(t, http.HandlerFunc(server.handleListStewards), req)
}

// stewardRows returns the steward list that h answers req with.
func stewardRows(t *testing.T, h http.Handler, req *http.Request) []StewardInfo {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp struct {
		Data []StewardInfo `json:"data"`
	}
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	return resp.Data
}

// fleetTestStewardProvider backs MemoryQuery with a fixed steward list for resolve tests.
type fleetTestStewardProvider struct {
	stewards []fleet.StewardData
}

func (p *fleetTestStewardProvider) GetAllStewards() []fleet.StewardData {
	return p.stewards
}

func (p *fleetTestStewardProvider) GetStewardsWithRecordedTenant(context.Context) ([]fleet.StewardData, error) {
	return p.stewards, nil
}

func makeSeedSteward(id, hostname, os, arch string, tags string) fleet.StewardData {
	return fleet.StewardData{
		ID:            id,
		TenantID:      "tenant-a",
		Status:        "online",
		LastHeartbeat: time.Now(),
		DNAAttributes: map[string]string{
			"hostname": hostname,
			"os":       os,
			"arch":     arch,
			"tags":     tags,
		},
	}
}

// seededFleetQuery returns a MemoryQuery backed by the given stewards.
func seededFleetQuery(stewards ...fleet.StewardData) fleet.FleetQuery {
	return fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: stewards})
}

// postResolveSelector simulates an unrestricted (root-scoped, mTLS admin) caller —
// carries ctxkeys.TenantScope as root (Issue #4335) so tests that don't care about
// tenant scoping aren't refused by the unset-scope fail-closed check.
func postResolveSelector(server *Server, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/fleet/resolve",
		bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(context.WithValue(req.Context(), ctxkeys.TenantScopeKey, ctxkeys.NewRootScope()))
	rec := httptest.NewRecorder()
	server.handleResolveSelector(rec, req)
	return rec
}

// postResolveSelectorWithTenant carries both ctxkeys.TenantID and the corresponding
// ctxkeys.TenantScope (Issue #4335): an empty tenantID means root (mirrors
// scopeForVerifiedAdminCert), a non-empty one means a tenant scope.
func postResolveSelectorWithTenant(server *Server, body, tenantID string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/fleet/resolve",
		bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	ctx := context.WithValue(req.Context(), ctxkeys.TenantID, tenantID)
	ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, scopeForVerifiedAdminCert(tenantID))
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	server.handleResolveSelector(rec, req)
	return rec
}

// ── handleResolveSelector: input validation ───────────────────────────────────

func TestHandleResolveSelector_MissingSelector_Returns400(t *testing.T) {
	server := setupTestServer(t)
	rec := postResolveSelector(server, `{"selector":""}`)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "MISSING_SELECTOR", resp.Error.Code)
}

func TestHandleResolveSelector_InvalidJSON_Returns400(t *testing.T) {
	server := setupTestServer(t)
	rec := postResolveSelector(server, `not json`)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "INVALID_JSON", resp.Error.Code)
}

func TestHandleResolveSelector_UnknownKey_Returns400(t *testing.T) {
	server := setupTestServer(t)
	rec := postResolveSelector(server, `{"selector":"typo:value"}`)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "INVALID_SELECTOR", resp.Error.Code)
}

// ── handleResolveSelector: resolution against seeded DNA data ─────────────────

func TestHandleResolveSelector_All_ReturnsAllStewards(t *testing.T) {
	server := setupTestServer(t)
	server.fleetQuery = seededFleetQuery(
		makeSeedSteward("s1", "web-01", "linux", "amd64", "prod"),
		makeSeedSteward("s2", "db-01", "linux", "arm64", "prod"),
		makeSeedSteward("s3", "win-01", "windows", "amd64", "prod"),
	)

	rec := postResolveSelector(server, `{"selector":"all"}`)
	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	list, ok := resp.Data.([]interface{})
	require.True(t, ok)
	assert.Len(t, list, 3)
}

func TestHandleResolveSelector_NameGlob_ExactMatch(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	server.fleetQuery = seededFleetQuery(
		makeSeedSteward("s1", "es-hv01", "linux", "amd64", "prod"),
		makeSeedSteward("s2", "es-hv02", "linux", "arm64", "prod"),
		makeSeedSteward("s3", "db-server-01", "linux", "amd64", "prod"),
	)

	rec := postResolveSelector(server, `{"selector":"name:es-hv0*"}`)
	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	list, ok := resp.Data.([]interface{})
	require.True(t, ok)
	// Exactly the two es-hv0* stewards, not db-server.
	assert.Len(t, list, 2)
}

func TestHandleResolveSelector_OS_Filter(t *testing.T) {
	server := setupTestServer(t)
	server.fleetQuery = seededFleetQuery(
		makeSeedSteward("s1", "linux-host", "linux", "amd64", "prod"),
		makeSeedSteward("s2", "win-host", "windows", "amd64", "prod"),
	)

	rec := postResolveSelector(server, `{"selector":"os:linux"}`)
	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	list, ok := resp.Data.([]interface{})
	require.True(t, ok)
	require.Len(t, list, 1)

	item := list[0].(map[string]interface{})
	dna := item["dna"].(map[string]interface{})
	assert.Equal(t, "linux", dna["os"])
}

// TestHandleResolveSelector_Fragments_PresentInResponse verifies that
// steward.DNA.Fragments (ADR-017) round-trip through the /api/v1/fleet/resolve
// response. This is the wire path the CLI's deriveHVPromoteCluster relies on
// to derive cluster candidates via clusterregistry.ClustersFromFragments
// (Issue #3317) — without it, steward.DNA.Fragments deserializes to nil on
// every CLI invocation regardless of what fragments the steward actually has.
func TestHandleResolveSelector_Fragments_PresentInResponse(t *testing.T) {
	server := setupTestServer(t)
	seed := makeSeedSteward("s1", "es-hv01", "linux", "amd64", "prod")
	seed.DNAFragments = []*commonpb.Fragment{
		{FragmentId: "cluster:cfg-lab.membership"},
	}
	server.fleetQuery = seededFleetQuery(seed)

	rec := postResolveSelector(server, `{"selector":"all"}`)
	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	list, ok := resp.Data.([]interface{})
	require.True(t, ok)
	require.Len(t, list, 1)

	item := list[0].(map[string]interface{})
	dna := item["dna"].(map[string]interface{})
	fragments, ok := dna["fragments"].([]interface{})
	require.True(t, ok, "dna.fragments must be present in the resolve response")
	require.Len(t, fragments, 1)
	frag := fragments[0].(map[string]interface{})
	assert.Equal(t, "cluster:cfg-lab.membership", frag["fragment_id"])
}

// TestHandleResolveSelector_LauncherIdentity verifies /api/v1/fleet/resolve
// surfaces the launcher DNA attributes as launcher_version / launcher_sha256,
// as the steward list and get endpoints do, and omits them for a steward that
// reports none.
func TestHandleResolveSelector_LauncherIdentity(t *testing.T) {
	server := setupTestServer(t)
	managed := makeSeedSteward("s1", "es-hv01", "linux", "amd64", "prod")
	managed.DNAAttributes["steward.launcher.version"] = "v1.4.0"
	managed.DNAAttributes["steward.launcher.sha256"] = "aabbccddeeff00112233"
	bare := makeSeedSteward("s2", "es-hv02", "linux", "amd64", "prod")
	server.fleetQuery = seededFleetQuery(managed, bare)

	rec := postResolveSelector(server, `{"selector":"all"}`)
	require.Equal(t, http.StatusOK, rec.Code)

	var resp struct {
		Data []StewardInfo `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Len(t, resp.Data, 2)
	byID := make(map[string]StewardInfo, len(resp.Data))
	for _, info := range resp.Data {
		byID[info.ID] = info
	}
	assert.Equal(t, "v1.4.0", byID["s1"].LauncherVersion)
	assert.Equal(t, "aabbccddeeff00112233", byID["s1"].LauncherSHA256)
	assert.Empty(t, byID["s2"].LauncherVersion)
	assert.Empty(t, byID["s2"].LauncherSHA256)
}

func TestHandleResolveSelector_Combined_NarrowsToOne(t *testing.T) {
	server := setupTestServer(t)
	server.fleetQuery = seededFleetQuery(
		makeSeedSteward("s1", "es-hv01", "linux", "arm64", "prod,web"),
		makeSeedSteward("s2", "es-hv02", "linux", "amd64", "prod,db"),
		makeSeedSteward("s3", "win-01", "windows", "amd64", "prod"),
	)

	// name glob + os + arch must select exactly s1.
	rec := postResolveSelector(server, `{"selector":"name:es-hv0* os:linux arch:arm64"}`)
	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	list, ok := resp.Data.([]interface{})
	require.True(t, ok)
	require.Len(t, list, 1)

	item := list[0].(map[string]interface{})
	dna := item["dna"].(map[string]interface{})
	assert.Equal(t, "es-hv01", dna["hostname"])
}

func TestHandleResolveSelector_FleetQueryError_Returns500(t *testing.T) {
	server := setupTestServer(t)
	server.fleetQuery = &failingFleetQuery{}

	rec := postResolveSelector(server, `{"selector":"all"}`)
	require.Equal(t, http.StatusInternalServerError, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "INTERNAL_ERROR", resp.Error.Code)
}

// ── handleResolveSelector: id: selector ──────────────────────────────────────

// TestHandleResolveSelector_IDSelector_SingleMatch verifies that id:<steward-id>
// returns the one matching steward and nothing else (exact match semantics).
func TestHandleResolveSelector_IDSelector_SingleMatch(t *testing.T) {
	server := setupTestServer(t)
	server.fleetQuery = seededFleetQuery(
		makeSeedSteward("steward-1780659937223058807", "host-a", "linux", "amd64", "prod"),
		makeSeedSteward("steward-other", "host-b", "linux", "arm64", "dev"),
	)

	rec := postResolveSelector(server, `{"selector":"id:steward-1780659937223058807"}`)
	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	list, ok := resp.Data.([]interface{})
	require.True(t, ok)
	require.Len(t, list, 1, "only the targeted steward should be returned")

	item := list[0].(map[string]interface{})
	assert.Equal(t, "steward-1780659937223058807", item["id"])
}

// TestHandleResolveSelector_IDSelector_NoMatch verifies that id: with an unknown
// steward ID returns an empty result set without error (not 404).
func TestHandleResolveSelector_IDSelector_NoMatch(t *testing.T) {
	server := setupTestServer(t)
	server.fleetQuery = seededFleetQuery(
		makeSeedSteward("steward-known", "host-a", "linux", "amd64", "prod"),
	)

	rec := postResolveSelector(server, `{"selector":"id:steward-nonexistent"}`)
	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	list, ok := resp.Data.([]interface{})
	require.True(t, ok)
	assert.Empty(t, list, "unknown steward ID must return empty result set, not an error")
}

// TestHandleResolveSelector_IDSelector_MultiValue verifies that id:a,b uses OR
// semantics — a steward matching either ID is included.
func TestHandleResolveSelector_IDSelector_MultiValue(t *testing.T) {
	server := setupTestServer(t)
	server.fleetQuery = seededFleetQuery(
		makeSeedSteward("steward-abc", "host-a", "linux", "amd64", "prod"),
		makeSeedSteward("steward-def", "host-b", "windows", "amd64", "prod"),
		makeSeedSteward("steward-other", "host-c", "linux", "arm64", "dev"),
	)

	rec := postResolveSelector(server, `{"selector":"id:steward-abc,steward-def"}`)
	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	list, ok := resp.Data.([]interface{})
	require.True(t, ok)
	require.Len(t, list, 2, "both comma-separated IDs should be returned")

	ids := make([]string, len(list))
	for i, item := range list {
		ids[i] = item.(map[string]interface{})["id"].(string)
	}
	assert.ElementsMatch(t, []string{"steward-abc", "steward-def"}, ids)
}

// TestHandleResolveSelector_IDSelector_AND_WithOS verifies AND semantics when
// id: is combined with another key — the steward must satisfy both.
func TestHandleResolveSelector_IDSelector_AND_WithOS(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	server.fleetQuery = seededFleetQuery(
		makeSeedSteward("steward-linux", "host-a", "linux", "amd64", "prod"),
		makeSeedSteward("steward-win", "host-b", "windows", "amd64", "prod"),
	)

	// steward-linux + os:windows → no match (AND semantics across keys).
	rec := postResolveSelector(server, `{"selector":"id:steward-linux os:windows"}`)
	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	list, ok := resp.Data.([]interface{})
	require.True(t, ok)
	assert.Empty(t, list, "id: and os: must be AND-combined — no match expected")
}

// TestHandleResolveSelector_IDSelector_UnknownKeyStillRejected verifies that other
// unknown keys remain rejected now that id: is in the accepted set.
func TestHandleResolveSelector_IDSelector_UnknownKeyStillRejected(t *testing.T) {
	server := setupTestServer(t)

	rec := postResolveSelector(server, `{"selector":"unknownkey:value"}`)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "INVALID_SELECTOR", resp.Error.Code)
	assert.Contains(t, resp.Error.Message, "id", "error message must list id in the valid key set")
}

// ── handleResolveSelector: subtree boundary enforcement ──────────────────────

// postResolveSelectorWithPrincipal sends a resolve request with both a principal
// and a tenant ID in context, simulating an authenticated operator session.
func postResolveSelectorWithPrincipal(server *Server, body, tenantID string, isAdmin bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/v1/fleet/resolve",
		bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	ctx := req.Context()
	if tenantID != "" {
		ctx = context.WithValue(ctx, ctxkeys.TenantID, tenantID)
	}
	if isAdmin {
		ctx = context.WithValue(ctx, principalContextKey, &Principal{Assurance: session.AssuranceBasic, TenantID: ""})
		ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, ctxkeys.NewRootScope())
	} else {
		ctx = context.WithValue(ctx, principalContextKey, &Principal{Assurance: session.AssuranceMachine, TenantID: tenantID})
		ctx = context.WithValue(ctx, ctxkeys.TenantScopeKey, scopeForVerifiedAdminCert(tenantID))
	}
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	server.handleResolveSelector(rec, req)
	return rec
}

// multiTenantFleet returns a fleet with stewards in several tenant positions for
// subtree boundary tests. seedSelectorFleetTree creates the hierarchy its tenant
// IDs belong to.
func multiTenantFleet() []fleet.StewardData {
	return []fleet.StewardData{
		{ID: "s-msp-a-client-1", TenantID: "client-1", Status: "online",
			LastHeartbeat: time.Now(), DNAAttributes: map[string]string{"hostname": "host-1"}},
		{ID: "s-msp-a-client-1-web", TenantID: "servers", Status: "online",
			LastHeartbeat: time.Now(), DNAAttributes: map[string]string{"hostname": "web-1"}},
		{ID: "s-msp-a-client-2", TenantID: "client-2", Status: "online",
			LastHeartbeat: time.Now(), DNAAttributes: map[string]string{"hostname": "host-2"}},
		{ID: "s-msp-b-client-1", TenantID: "client-b", Status: "online",
			LastHeartbeat: time.Now(), DNAAttributes: map[string]string{"hostname": "host-3"}},
	}
}

// seedSelectorFleetTree extends seedTenantTree with the rest of multiTenantFleet's
// tenants: msp-a > {client-1 > servers, client-2} and msp-b > client-b.
func seedSelectorFleetTree(t *testing.T, server *Server) {
	t.Helper()
	seedTenantTree(t, server)
	for _, req := range []*tenant.TenantRequest{
		{ID: "client-2", ParentID: "msp-a"},
		{ID: "servers", ParentID: "client-1"},
		{ID: "client-b", ParentID: "msp-b"},
	} {
		_, err := server.tenantManager.CreateTenant(context.Background(), req)
		require.NoError(t, err)
	}
}

// resolveIDs unmarshals the response steward list and returns their IDs.
func resolveIDs(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	list, ok := resp.Data.([]interface{})
	require.True(t, ok)
	ids := make([]string, len(list))
	for i, item := range list {
		ids[i] = item.(map[string]interface{})["id"].(string)
	}
	return ids
}

// TestHandleResolveSelector_SubtreeBoundary_DefaultSubtree verifies that an
// operator with no explicit tenant prefix in the selector sees their entire
// subtree (exact tenant + descendants), not just the exact tenant.
func TestHandleResolveSelector_SubtreeBoundary_DefaultSubtree(t *testing.T) {
	server := setupTestServer(t)
	seedTenantTree(t, server)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: []fleet.StewardData{
		{ID: "s-msp-a", TenantID: "msp-a", Status: "online", LastHeartbeat: time.Now()},
		{ID: "s-client-1", TenantID: "client-1", Status: "online", LastHeartbeat: time.Now()},
		{ID: "s-msp-b", TenantID: "msp-b", Status: "online", LastHeartbeat: time.Now()},
		{ID: "s-msp-ab", TenantID: "msp-ab", Status: "online", LastHeartbeat: time.Now()},
	}})

	// Operator at msp-a with the "all" selector sees msp-a AND its child client-1,
	// resolved from the tenant tree's ParentID ancestry — never msp-b or msp-ab.
	rec := postResolveSelectorWithTenant(server, `{"selector":"all"}`, "msp-a")
	require.Equal(t, http.StatusOK, rec.Code)

	ids := resolveIDs(t, rec)
	assert.ElementsMatch(t, []string{"s-msp-a", "s-client-1"}, ids)
}

// TestHandleResolveSelector_SubtreeBoundary_ExplicitDescendantAllowed verifies
// that an operator may explicitly target a descendant tenant in their selector.
func TestHandleResolveSelector_SubtreeBoundary_ExplicitDescendantAllowed(t *testing.T) {
	server := setupTestServer(t)
	seedSelectorFleetTree(t, server)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: multiTenantFleet()})

	// Operator at msp-a targets descendant msp-a/client-1/servers explicitly.
	rec := postResolveSelectorWithTenant(server, `{"selector":"msp-a/client-1/servers/all"}`, "msp-a")
	require.Equal(t, http.StatusOK, rec.Code)

	ids := resolveIDs(t, rec)
	assert.Contains(t, ids, "s-msp-a-client-1-web")
	assert.NotContains(t, ids, "s-msp-a-client-1")
	assert.NotContains(t, ids, "s-msp-a-client-2")
}

// TestHandleResolveSelector_SubtreeBoundary_SiblingRejected verifies that an
// operator cannot target a sibling tenant — the request returns 403.
func TestHandleResolveSelector_SubtreeBoundary_SiblingRejected(t *testing.T) {
	server := setupTestServer(t)
	seedSelectorFleetTree(t, server)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: multiTenantFleet()})

	// Operator at client-1 attempts to target its sibling msp-a/client-2 — must be 403.
	rec := postResolveSelectorWithTenant(server, `{"selector":"msp-a/client-2/all"}`, "client-1")
	require.Equal(t, http.StatusForbidden, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "CROSS_TENANT", resp.Error.Code)
}

// TestHandleResolveSelector_SubtreeBoundary_UnrelatedTenantRejected verifies
// that targeting a completely unrelated tenant returns 403.
func TestHandleResolveSelector_SubtreeBoundary_UnrelatedTenantRejected(t *testing.T) {
	server := setupTestServer(t)
	seedSelectorFleetTree(t, server)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: multiTenantFleet()})

	// Operator at client-1 attempts to target msp-b/client-b — must be 403.
	rec := postResolveSelectorWithTenant(server, `{"selector":"msp-b/client-b/all"}`, "client-1")
	require.Equal(t, http.StatusForbidden, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "CROSS_TENANT", resp.Error.Code)
}

// TestHandleResolveSelector_SubtreeBoundary_ParentTargetsDescendant verifies
// that a parent operator can explicitly target a child or grandchild tenant.
func TestHandleResolveSelector_SubtreeBoundary_ParentTargetsDescendant(t *testing.T) {
	server := setupTestServer(t)
	seedSelectorFleetTree(t, server)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: multiTenantFleet()})

	// Operator at msp-a (parent) targets msp-a/client-1 (child).
	rec := postResolveSelectorWithTenant(server, `{"selector":"msp-a/client-1/all"}`, "msp-a")
	require.Equal(t, http.StatusOK, rec.Code)

	// A selector path reaches the named tenant's subtree, resolved through ParentID
	// ancestry, so the grandchild is matched and the sibling is not.
	ids := resolveIDs(t, rec)
	assert.ElementsMatch(t, []string{"s-msp-a-client-1", "s-msp-a-client-1-web"}, ids)
}

// TestHandleResolveSelector_SubtreeBoundary_AdminUnrestricted verifies that an
// admin caller (empty tenant, IsAdmin=true) is not limited by subtree boundaries.
func TestHandleResolveSelector_SubtreeBoundary_AdminUnrestricted(t *testing.T) {
	server := setupTestServer(t)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: multiTenantFleet()})

	// Admin with "all" — must see everything.
	rec := postResolveSelectorWithPrincipal(server, `{"selector":"all"}`, "", true)
	require.Equal(t, http.StatusOK, rec.Code)

	ids := resolveIDs(t, rec)
	assert.Len(t, ids, len(multiTenantFleet()), "admin must see all stewards")
}

// TestHandleResolveSelector_SubtreeBoundary_ExplicitOwnTenantAllowed verifies
// that a caller may explicitly name their own tenant as the selector prefix.
func TestHandleResolveSelector_SubtreeBoundary_ExplicitOwnTenantAllowed(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	seedSelectorFleetTree(t, server)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: multiTenantFleet()})

	// Operator at client-1 explicitly targets msp-a/client-1 (themselves).
	rec := postResolveSelectorWithTenant(server, `{"selector":"msp-a/client-1/all"}`, "client-1")
	require.Equal(t, http.StatusOK, rec.Code)

	ids := resolveIDs(t, rec)
	assert.ElementsMatch(t, []string{"s-msp-a-client-1", "s-msp-a-client-1-web"}, ids,
		"the caller's own tenant path covers its subtree and nothing beside it")
}

// TestHandleResolveSelector_TenantIsolation verifies that a caller authenticated
// as tenant-a cannot see tenant-b stewards even when the selector would otherwise
// match them (e.g. "all"). The authenticated tenant is always AND-ed onto the filter.
// TestHandleResolveSelector_UnsetTenantScope_Refused is the [REQUIRED TEST] for Issue
// #4335: a request whose ctxkeys.TenantScope was never established (the plumbing-bug
// signature) must be refused, not silently resolved fleet-wide the way a raw
// ctxkeys.TenantID=="" comparison would treat it.
func TestHandleResolveSelector_UnsetTenantScope_Refused(t *testing.T) {
	server := setupTestServer(t)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: multiTenantFleet()})

	req := httptest.NewRequest(http.MethodPost, "/api/v1/fleet/resolve",
		bytes.NewBufferString(`{"selector":"all"}`))
	req.Header.Set("Content-Type", "application/json")
	// Deliberately no ctxkeys.TenantScopeKey in context.
	rec := httptest.NewRecorder()
	server.handleResolveSelector(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code,
		"an unset tenant scope must be refused, not resolved fleet-wide: %s", rec.Body.String())
}

func TestHandleResolveSelector_TenantIsolation(t *testing.T) {
	server := setupTestServer(t)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{
		stewards: []fleet.StewardData{
			{
				ID:            "tenant-a-steward",
				TenantID:      "tenant-a",
				Status:        "online",
				LastHeartbeat: time.Now(),
				DNAAttributes: map[string]string{"hostname": "host-a", "os": "linux", "arch": "amd64"},
			},
			{
				ID:            "tenant-b-steward",
				TenantID:      "tenant-b",
				Status:        "online",
				LastHeartbeat: time.Now(),
				DNAAttributes: map[string]string{"hostname": "host-b", "os": "linux", "arch": "amd64"},
			},
		},
	})

	// Authenticated as tenant-a with an "all" selector — must only see tenant-a's steward.
	rec := postResolveSelectorWithTenant(server, `{"selector":"all"}`, "tenant-a")
	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	list, ok := resp.Data.([]interface{})
	require.True(t, ok)
	require.Len(t, list, 1, "tenant-a must only see its own steward")

	item := list[0].(map[string]interface{})
	assert.Equal(t, "tenant-a-steward", item["id"])
}

// TestHandleResolveSelector_TenantIDPresentInResponse verifies that the
// tenant_id field is populated on each resolved StewardInfo entry, completing
// the contract the CLI-side StewardInfo type already declares.
func TestHandleResolveSelector_TenantIDPresentInResponse(t *testing.T) {
	server := setupTestServer(t)
	server.fleetQuery = seededFleetQuery(
		makeSeedSteward("steward-123", "hv01", "linux", "amd64", "prod"),
	)
	// makeSeedSteward hard-codes TenantID = "tenant-a" in the fleet data;
	// the handler must now forward it in the JSON response.

	rec := postResolveSelector(server, `{"selector":"all"}`)
	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	list, ok := resp.Data.([]interface{})
	require.True(t, ok)
	require.Len(t, list, 1)

	item := list[0].(map[string]interface{})
	assert.Equal(t, "tenant-a", item["tenant_id"],
		"tenant_id must be present in the resolve response so the CLI can derive it without a second round-trip")
}

// TestHandleFleetHealth_HiddenExcludedFromCounts verifies that a hidden active steward
// is NOT counted in Healthy/Degraded but IS counted in the non-suppressible Hidden field.
func TestHandleFleetHealth_HiddenExcludedFromCounts(t *testing.T) {
	now := time.Now()
	server := setupTestServer(t)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{
		stewards: []fleet.StewardData{
			// visible active steward — counted Healthy
			{ID: "s-visible", TenantID: "t", Status: "active", LastHeartbeat: now.Add(-1 * time.Minute)},
			// hidden active steward — must NOT be counted Healthy; counted in Hidden
			{ID: "s-hidden", TenantID: "t", Status: "active", LastHeartbeat: now.Add(-1 * time.Minute), Hidden: true},
		},
	})

	rec := getFleetHealth(server)
	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	raw, err := json.Marshal(resp.Data)
	require.NoError(t, err)
	var h struct {
		Healthy     int `json:"healthy"`
		Degraded    int `json:"degraded"`
		Unreachable int `json:"unreachable"`
		Hidden      int `json:"hidden"`
	}
	require.NoError(t, json.Unmarshal(raw, &h))

	assert.Equal(t, 1, h.Healthy, "only visible active steward counted Healthy")
	assert.Equal(t, 0, h.Degraded)
	assert.Equal(t, 0, h.Unreachable)
	assert.Equal(t, 1, h.Hidden, "hidden steward must be counted in hidden field")
}

// TestHandleFleetHealth_HiddenCountNonSuppressible verifies that the hidden count appears
// in the response regardless of any include_hidden param (it is non-suppressible by design).
func TestHandleFleetHealth_HiddenCountNonSuppressible(t *testing.T) {
	now := time.Now()
	server := setupTestServer(t)
	server.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{
		stewards: []fleet.StewardData{
			{ID: "s-hidden-2", TenantID: "t", Status: "active", LastHeartbeat: now.Add(-1 * time.Minute), Hidden: true},
		},
	})

	// No include_hidden param — hidden count must still be present.
	rec := getFleetHealth(server)
	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	raw, err := json.Marshal(resp.Data)
	require.NoError(t, err)
	var h struct {
		Hidden int `json:"hidden"`
	}
	require.NoError(t, json.Unmarshal(raw, &h))
	assert.Equal(t, 1, h.Hidden, "hidden count must be in health response even without include_hidden")
}

// TestHandleResolveSelector_ShowsRetiredStewards: the read still returns the
// deregistered and revoked stewards that action routes leave out.
func TestHandleResolveSelector_ShowsRetiredStewards(t *testing.T) {
	t.Parallel()
	server := setupTestServer(t)
	active, lost, deregistered, revoked := seedOneStewardPerReach(t, server, "msp-a")

	rec := postResolveSelectorWithTenant(server, `{"selector":"all"}`, "msp-a")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp struct {
		Data []StewardInfo `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	ids := make([]string, 0, len(resp.Data))
	for _, st := range resp.Data {
		ids = append(ids, st.ID)
	}
	assert.ElementsMatch(t, []string{active, lost, deregistered, revoked}, ids)
}
