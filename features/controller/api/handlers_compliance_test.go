// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/service"
	reportsprovider "github.com/cfgis/cfgms/features/reports/provider"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	eginterfaces "github.com/cfgis/cfgms/pkg/entitygraph/interfaces"
	egsqlite "github.com/cfgis/cfgms/pkg/entitygraph/providers/sqlite"
	egtypes "github.com/cfgis/cfgms/pkg/entitygraph/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// setupComplianceTestServer creates a test server with a real DataProvider backed
// by a t.TempDir()-isolated SQLite entity graph provider (ADR-022), following the
// real-component TDD mandate (no mocks). Returns the server and the underlying
// entity graph provider so individual tests can seed fixture drift observations.
func setupComplianceTestServer(t *testing.T) (*Server, *egsqlite.SQLiteEntityGraphProvider) {
	t.Helper()
	server := setupTestServer(t)
	return server, attachComplianceProvider(t, server)
}

// attachComplianceProvider gives server the DataProvider of setupComplianceTestServer.
func attachComplianceProvider(t *testing.T, server *Server) *egsqlite.SQLiteEntityGraphProvider {
	t.Helper()
	path := filepath.Join(t.TempDir(), "eg.db")
	egProvider, err := egsqlite.NewSQLiteEntityGraphProvider(path)
	require.NoError(t, err, "failed to create test entity graph provider")
	t.Cleanup(func() {
		if err := egProvider.Close(); err != nil {
			t.Logf("entity graph provider Close() failed: %v", err)
		}
	})

	dp := reportsprovider.New(egProvider, logging.NewNoopLogger())
	server.SetDataProvider(dp)
	return egProvider
}

// storeDNAPair records one drift-diff observation for deviceID's fragment
// attribute, changing it from prevVal to currVal. This is the entity graph
// shape (ADR-022) the migrated DataProvider reads via ListDrifted: a real
// SQLite-backed drift-diff observation, not a mocked DriftEvent. The
// attribute name is also the fragment id, so callers passing a security-
// category name (e.g. "security:firewall_rules") get a critical-severity
// event via drift.CategorizeAttributeSeverity — matching the pre-migration
// flat-store detector's keyword classification.
func storeDNAPair(t *testing.T, egp eginterfaces.EntityGraphProvider, deviceID, fragmentID, prevVal, currVal string) {
	t.Helper()
	eid, err := egtypes.NewEID("host", deviceID, fragmentID)
	require.NoError(t, err, "failed to construct fragment entity ID")

	now := time.Now()
	err = egp.ReportObservations(context.Background(), eginterfaces.ObservationBatch{
		Source: deviceID,
		Observations: []egtypes.Observation{
			{
				Source:     deviceID,
				ObservedAt: now,
				RecordedAt: now,
				Subject:    eid.String(),
				Kind:       egtypes.ObservationKindDriftDiff,
				Confidence: egtypes.ConfidenceHigh,
				Payload: map[string]interface{}{
					"config_revision": "rev-1",
					"fields": []interface{}{
						map[string]interface{}{
							"attribute": fragmentID,
							"desired":   prevVal,
							"actual":    currVal,
							"matching":  false,
						},
					},
				},
			},
		},
	})
	require.NoError(t, err, "failed to store drift-diff observation")
}

// ── handleGetStewardCompliance ────────────────────────────────────────────────

func TestHandleGetStewardCompliance(t *testing.T) {
	t.Parallel()
	t.Run("503 when data provider unavailable", func(t *testing.T) {
		// No data provider wired — all compliance handlers must return 503.
		server := setupTestServer(t)
		require.NoError(t, server.controllerService.RegisterSteward("s1", "test-tenant", "addr-1", "online"))
		apiKey := NewTestKey(t, server, []string{"steward:read-compliance"})

		req := httptest.NewRequest("GET", "/api/v1/stewards/s1/compliance", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})

	t.Run("steward not found returns 404", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)
		apiKey := NewTestKey(t, server, []string{"steward:read-compliance"})

		req := httptest.NewRequest("GET", "/api/v1/stewards/nonexistent/compliance", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	// [REQUIRED AC TEST] A steward with real detected drift (fixture DNA history
	// showing a genuine attribute change) reports non-compliant status even though
	// its connection status is "active."
	t.Run("drift detected reports non-compliant even when active", func(t *testing.T) {
		server, sm := setupComplianceTestServer(t)
		apiKey := NewTestKey(t, server, []string{"steward:read-compliance"})

		// Register the steward as "active" — liveness says it is healthy.
		require.NoError(t, server.controllerService.RegisterSteward("drifted-steward", "test-tenant", "addr-1", "active"))

		// Store two DNA snapshots with a changed network fragment. A hostname change
		// produces SeverityWarning; combined with 3 pairs we need ≥3 warning events to
		// lower ComplianceScore below 0.8 (medium risk). Simpler: a security:firewall
		// attribute triggers SeverityCritical → RiskLevelCritical immediately.
		storeDNAPair(t, sm, "drifted-steward", "security:firewall_rules", "allow-all", "deny-all")

		req := httptest.NewRequest("GET", "/api/v1/stewards/drifted-steward/compliance", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)

		var resp ComplianceStatusResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))

		// Compliance must reflect the drift signal, not liveness.
		assert.NotEqual(t, "compliant", resp.Status, "drifted-steward should not report compliant")
		// Liveness must remain available separately.
		assert.Equal(t, "active", resp.ConnectionStatus, "connection_status must reflect the actual liveness")
	})

	// [REQUIRED AC TEST] A steward with no drift and no history reports compliant
	// regardless of connection status (matches calculateComplianceScore's "no events
	// = 1.0" default → RiskLevelLow → compliant).
	t.Run("no history reports compliant regardless of connection status", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)
		apiKey := NewTestKey(t, server, []string{"steward:read-compliance"})

		// Register as "lost" — liveness says it is down. No DNA records exist.
		require.NoError(t, server.controllerService.RegisterSteward("lost-no-drift", "test-tenant", "addr-2", "lost"))

		req := httptest.NewRequest("GET", "/api/v1/stewards/lost-no-drift/compliance", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)

		var resp ComplianceStatusResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))

		// No drift events → score=1.0 → RiskLevelLow → compliant.
		assert.Equal(t, "compliant", resp.Status)
		// Connection status is still visible separately.
		assert.Equal(t, "lost", resp.ConnectionStatus)
	})

	// [REQUIRED AC TEST] A steward with one fixture critical-severity drift event
	// but an otherwise-high aggregate ComplianceScore still reports critical — proves
	// the handler reads RiskLevel's critical-event override, not a re-derived score
	// threshold that would drop it.
	//
	// One critical-severity event (security:firewall change) produces a ComplianceScore
	// of 0.8 (1.0 - 1.0/5.0). Score 0.8 alone maps to RiskLevelLow (< 0.8 threshold)
	// — a handler re-deriving from ComplianceScore without the override would report
	// "compliant". calculateRiskLevel's "criticalCount > 0" override forces
	// RiskLevelCritical regardless; reading RiskLevel directly preserves it.
	t.Run("single critical drift event overrides high aggregate score to report critical", func(t *testing.T) {
		server, sm := setupComplianceTestServer(t)
		apiKey := NewTestKey(t, server, []string{"steward:read-compliance"})

		require.NoError(t, server.controllerService.RegisterSteward("high-score-critical", "test-tenant", "addr-3", "online"))

		// Exactly 2 snapshots → 1 drift event pair → SeverityCritical for security:firewall.
		// ComplianceScore = 1.0 - (1.0/1.0)/5.0 = 0.8.
		// Without the criticalCount override, score=0.8 → RiskLevelLow → "compliant" (wrong).
		// With the override: criticalCount=1 > 0 → RiskLevelCritical → "critical" (correct).
		storeDNAPair(t, sm, "high-score-critical", "security:firewall_rules", "allow-all", "deny-all")

		req := httptest.NewRequest("GET", "/api/v1/stewards/high-score-critical/compliance", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)

		var resp ComplianceStatusResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))

		assert.Equal(t, "critical", resp.Status,
			"single critical event must force critical even when aggregate score is 0.8")
		assert.Equal(t, "critical", resp.AlertLevel)
	})

	// Storage-failure path: the DNA storage manager backing the real DataProvider
	// is closed before the request, so every GetHistory read fails. The provider
	// logs and skips the device, returning a stats map with no entry for it — the
	// handler must surface that as 500 rather than publishing the zero-value
	// DeviceStats (whose empty RiskLevel would render as a "critical" verdict).
	t.Run("storage failure returns 500", func(t *testing.T) {
		server, sm := setupComplianceTestServer(t)
		apiKey := NewTestKey(t, server, []string{"steward:read-compliance"})

		require.NoError(t, server.controllerService.RegisterSteward("storage-down", "test-tenant", "addr-5", "online"))

		// Close the SQLite-backed manager; the t.Cleanup close is idempotent.
		require.NoError(t, sm.Close(), "closing the storage manager must succeed")

		req := httptest.NewRequest("GET", "/api/v1/stewards/storage-down/compliance", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusInternalServerError, rec.Code,
			"a storage failure must not be reported as a compliance verdict")
		assert.NotContains(t, rec.Body.String(), "critical",
			"the response must not fabricate a compliance status from missing stats")
	})

	t.Run("last_checked falls back to heartbeat when no DNA records", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)
		apiKey := NewTestKey(t, server, []string{"steward:read-compliance"})

		require.NoError(t, server.controllerService.RegisterSteward("s-heartbeat", "test-tenant", "addr-4", "online"))

		req := httptest.NewRequest("GET", "/api/v1/stewards/s-heartbeat/compliance", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)

		var resp ComplianceStatusResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		assert.NotEmpty(t, resp.LastChecked)
	})

	t.Run("last_checked of a steward a peer serves is its recorded heartbeat", func(t *testing.T) {
		p := newPeerServedSteward(t, true)
		attachComplianceProvider(t, p.server)
		beat := p.recordHeartbeatAge(t, 6*time.Minute)

		req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/"+p.id+"/compliance", nil)
		req.Header.Set("X-API-Key", NewEphemeralTestKey(t, p.server, []string{"steward:read-compliance"}, "msp-a", 5*time.Minute))
		rec := httptest.NewRecorder()
		p.server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp ComplianceStatusResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		assert.Equal(t, beat.UTC().Format(time.RFC3339), resp.LastChecked)
	})
}

// A steward this node loaded as lost and that connected to a peer node since is active in
// its durable record: both compliance routes show it active, not lost.
func TestHandleGetStewardCompliance_LostEntryOnAPeerNodeIsNotLost(t *testing.T) {
	t.Parallel()
	server, _ := setupComplianceTestServer(t)
	store := pkgtesting.SetupTestStorage(t).GetStewardStore()
	server.stewardStore = store
	apiKey := NewTestKey(t, server, []string{"steward:read-compliance"})
	require.NoError(t, server.controllerService.RegisterSteward("peer-steward", "test-tenant", "addr", "lost"))
	require.NoError(t, store.RegisterSteward(context.Background(), &business.StewardRecord{
		ID: "peer-steward", TenantID: "test-tenant", Status: business.StewardStatusActive, RegisteredAt: time.Now().UTC(),
	}))

	for _, path := range []string{"/compliance", "/compliance/report"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/stewards/peer-steward"+path, nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp struct {
			ConnectionStatus string `json:"connection_status"`
		}
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		assert.Equal(t, "active", resp.ConnectionStatus, path)
	}
}

func TestHandleGetStewardCompliance_TenantIsolation(t *testing.T) {
	t.Parallel()
	t.Run("tenant-A caller gets 404 for tenant-B steward", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)
		apiKey := NewEphemeralTestKey(t, server, []string{"steward:read-compliance"}, "tenant-a", 5*time.Minute)

		require.NoError(t, server.controllerService.RegisterSteward("steward-b", "tenant-b", "addr-b", "online"))

		req := httptest.NewRequest("GET", "/api/v1/stewards/steward-b/compliance", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("tenant-A caller can see own steward", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)
		apiKey := NewEphemeralTestKey(t, server, []string{"steward:read-compliance"}, "tenant-a", 5*time.Minute)

		require.NoError(t, server.controllerService.RegisterSteward("steward-a", "tenant-a", "addr-a", "online"))

		req := httptest.NewRequest("GET", "/api/v1/stewards/steward-a/compliance", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("msp-a caller can see descendant-tenant steward", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)
		seedScopeTenants(t, server)
		apiKey := NewEphemeralTestKey(t, server, []string{"steward:read-compliance"}, "msp-a", 5*time.Minute)

		require.NoError(t, server.controllerService.RegisterSteward("steward-child", "client-1", "addr-c", "online"))

		req := httptest.NewRequest("GET", "/api/v1/stewards/steward-child/compliance", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
	})

	t.Run("scoped context blocks cross-tenant access", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)

		require.NoError(t, server.controllerService.RegisterSteward("steward-b", "tenant-b", "addr-b", "online"))

		req := httptest.NewRequest("GET", "/api/v1/stewards/steward-b/compliance", nil)
		req = mux.SetURLVars(req, map[string]string{"id": "steward-b"})
		req = withTenant(req, "tenant-a")
		rec := httptest.NewRecorder()
		server.handleGetStewardCompliance(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
	})
}

// ── handleGetStewardComplianceReport ─────────────────────────────────────────

func TestHandleGetStewardComplianceReport(t *testing.T) {
	t.Parallel()
	t.Run("503 when data provider unavailable", func(t *testing.T) {
		server := setupTestServer(t)
		require.NoError(t, server.controllerService.RegisterSteward("s1", "test-tenant", "addr-1", "online"))
		apiKey := NewTestKey(t, server, []string{"steward:read-compliance"})

		req := httptest.NewRequest("GET", "/api/v1/stewards/s1/compliance/report", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})

	t.Run("steward not found returns 404", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)
		apiKey := NewTestKey(t, server, []string{"steward:read-compliance"})

		req := httptest.NewRequest("GET", "/api/v1/stewards/nonexistent/compliance/report", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("no history reports compliant in report", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)
		apiKey := NewTestKey(t, server, []string{"steward:read-compliance"})

		require.NoError(t, server.controllerService.RegisterSteward("clean-steward", "test-tenant", "addr-1", "online"))

		req := httptest.NewRequest("GET", "/api/v1/stewards/clean-steward/compliance/report", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)

		var resp ComplianceReportResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		assert.Equal(t, "clean-steward", resp.DeviceID)
		assert.Equal(t, "compliant", resp.Status)
		assert.NotEmpty(t, resp.ReportGeneratedAt)
	})

	t.Run("drift detected steward reports critical in report", func(t *testing.T) {
		server, sm := setupComplianceTestServer(t)
		apiKey := NewTestKey(t, server, []string{"steward:read-compliance"})

		require.NoError(t, server.controllerService.RegisterSteward("drifted-report", "test-tenant", "addr-2", "active"))
		storeDNAPair(t, sm, "drifted-report", "security:firewall_rules", "allow-all", "deny-all")

		req := httptest.NewRequest("GET", "/api/v1/stewards/drifted-report/compliance/report", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)

		var resp ComplianceReportResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		assert.Equal(t, "critical", resp.Status)
		// Liveness is present separately; drift drove the status, not the connection.
		assert.Equal(t, "active", resp.ConnectionStatus)
	})

	// Storage-failure path for the report handler: same mechanism as
	// TestHandleGetStewardCompliance/"storage failure returns 500".
	t.Run("storage failure returns 500", func(t *testing.T) {
		server, sm := setupComplianceTestServer(t)
		apiKey := NewTestKey(t, server, []string{"steward:read-compliance"})

		require.NoError(t, server.controllerService.RegisterSteward("report-storage-down", "test-tenant", "addr-4", "active"))
		require.NoError(t, sm.Close(), "closing the storage manager must succeed")

		req := httptest.NewRequest("GET", "/api/v1/stewards/report-storage-down/compliance/report", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusInternalServerError, rec.Code,
			"a storage failure must not be reported as a compliance verdict")
		assert.NotContains(t, rec.Body.String(), "critical",
			"the response must not fabricate a compliance status from missing stats")
	})

	t.Run("report includes connection_status distinct from status", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)
		apiKey := NewTestKey(t, server, []string{"steward:read-compliance"})

		require.NoError(t, server.controllerService.RegisterSteward("s-lost", "test-tenant", "addr-3", "lost"))

		req := httptest.NewRequest("GET", "/api/v1/stewards/s-lost/compliance/report", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)

		var resp ComplianceReportResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		// No DNA history → compliant, even though lost.
		assert.Equal(t, "compliant", resp.Status)
		// Connection status is the real liveness — not mislabeled as compliance.
		assert.Equal(t, "lost", resp.ConnectionStatus)
	})
}

func TestHandleGetStewardComplianceReport_TenantIsolation(t *testing.T) {
	t.Parallel()
	t.Run("tenant-A caller gets 404 for tenant-B steward report", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)

		require.NoError(t, server.controllerService.RegisterSteward("steward-b", "tenant-b", "addr-b", "online"))

		req := httptest.NewRequest("GET", "/api/v1/stewards/steward-b/compliance/report", nil)
		req = mux.SetURLVars(req, map[string]string{"id": "steward-b"})
		req = withTenant(req, "tenant-a")
		rec := httptest.NewRecorder()
		server.handleGetStewardComplianceReport(rec, req)

		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

	t.Run("tenant-A caller can see own steward report", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)

		require.NoError(t, server.controllerService.RegisterSteward("steward-a", "tenant-a", "addr-a", "online"))

		req := httptest.NewRequest("GET", "/api/v1/stewards/steward-a/compliance/report", nil)
		req = mux.SetURLVars(req, map[string]string{"id": "steward-a"})
		req = withTenant(req, "tenant-a")
		rec := httptest.NewRecorder()
		server.handleGetStewardComplianceReport(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
	})
}

// ── handleGetComplianceSummary ────────────────────────────────────────────────

func TestHandleGetComplianceSummary(t *testing.T) {
	t.Parallel()
	t.Run("503 when data provider unavailable", func(t *testing.T) {
		server := setupTestServer(t)
		apiKey := NewTestKey(t, server, []string{"compliance:read-summary"})

		req := httptest.NewRequest("GET", "/api/v1/compliance/summary", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})

	t.Run("no stewards returns zero counts", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)
		apiKey := NewTestKey(t, server, []string{"compliance:read-summary"})

		req := httptest.NewRequest("GET", "/api/v1/compliance/summary", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)

		var resp ComplianceSummaryResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		assert.Equal(t, 0, resp.TotalDevices)
		assert.Equal(t, 0, resp.CompliantDevices)
		assert.Empty(t, resp.ByTenant)
	})

	// Root callers see all tenants' stewards; compliance buckets derive from drift
	// signal, not liveness. Calling the handler directly with an explicit root
	// scope (Issue #4665: a context with no caller at all is refused, not root).
	t.Run("root caller sees drift-based compliance counts", func(t *testing.T) {
		server, sm := setupComplianceTestServer(t)

		require.NoError(t, server.controllerService.RegisterSteward("s1", "tenant-1", "addr-1", "online"))
		require.NoError(t, server.controllerService.RegisterSteward("s2", "tenant-1", "addr-2", "offline"))
		require.NoError(t, server.controllerService.RegisterSteward("s3", "tenant-2", "addr-3", "online"))

		// s1 has critical drift; s2 and s3 have no DNA history → compliant.
		storeDNAPair(t, sm, "s1", "security:firewall_rules", "allow-all", "deny-all")

		req := withTenant(httptest.NewRequest("GET", "/api/v1/compliance/summary", nil), "")
		rec := httptest.NewRecorder()
		server.handleGetComplianceSummary(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)

		var resp ComplianceSummaryResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		assert.Equal(t, 3, resp.TotalDevices)
		// s1 has drift → critical; s2 and s3 have no history → compliant.
		// Offline s2 must NOT be counted as critical (liveness ≠ compliance).
		assert.Equal(t, 2, resp.CompliantDevices, "offline steward with no drift must be compliant")
		assert.Equal(t, 1, resp.CriticalDevices, "only the drifted steward is critical")
		assert.Len(t, resp.ByTenant, 2)
	})

	// Storage-failure path for the summary handler. Unlike the per-steward
	// handlers this is only reachable once at least one steward ID is collected,
	// so a steward is registered before the storage manager is closed.
	t.Run("storage failure returns 500", func(t *testing.T) {
		server, sm := setupComplianceTestServer(t)
		apiKey := NewTestKey(t, server, []string{"compliance:read-summary"})

		require.NoError(t, server.controllerService.RegisterSteward("summary-storage-down", "test-tenant", "addr-1", "online"))
		require.NoError(t, sm.Close(), "closing the storage manager must succeed")

		req := httptest.NewRequest("GET", "/api/v1/compliance/summary", nil)
		req.Header.Set("X-API-Key", apiKey)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)

		require.Equal(t, http.StatusInternalServerError, rec.Code,
			"a storage failure must not be published as aggregate compliance counts")
		assert.NotContains(t, rec.Body.String(), "total_devices",
			"no summary body may be emitted when the device stats are incomplete")
	})

	t.Run("root caller tenant filter returns matching stewards only", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)

		require.NoError(t, server.controllerService.RegisterSteward("s1", "tenant-1", "addr-1", "online"))
		require.NoError(t, server.controllerService.RegisterSteward("s2", "tenant-2", "addr-2", "online"))

		req := withTenant(httptest.NewRequest("GET", "/api/v1/compliance/summary?tenant_id=tenant-1", nil), "")
		rec := httptest.NewRecorder()
		server.handleGetComplianceSummary(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)

		var resp ComplianceSummaryResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		assert.Equal(t, 1, resp.TotalDevices)
		assert.Equal(t, 1, resp.CompliantDevices)
		assert.Len(t, resp.ByTenant, 1)
		assert.Equal(t, "tenant-1", resp.ByTenant[0].TenantID)
	})

	t.Run("root caller tenant filter with no match returns zero counts", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)

		require.NoError(t, server.controllerService.RegisterSteward("s1", "tenant-1", "addr-1", "online"))

		req := withTenant(httptest.NewRequest("GET", "/api/v1/compliance/summary?tenant_id=nonexistent", nil), "")
		rec := httptest.NewRecorder()
		server.handleGetComplianceSummary(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)

		var resp ComplianceSummaryResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		assert.Equal(t, 0, resp.TotalDevices)
		assert.Empty(t, resp.ByTenant)
	})
}

func TestHandleGetComplianceSummary_TenantIsolation(t *testing.T) {
	t.Parallel()
	// [REQUIRED TEST]: a tenant-A caller hitting /api/v1/compliance/summary never
	// sees tenant-B's by_tenant entry, even when no tenant_id param is supplied.
	t.Run("tenant-A caller never sees tenant-B data in by_tenant", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)

		require.NoError(t, server.controllerService.RegisterSteward("s-a", "tenant-a", "addr-a", "online"))
		require.NoError(t, server.controllerService.RegisterSteward("s-b", "tenant-b", "addr-b", "online"))

		req := httptest.NewRequest("GET", "/api/v1/compliance/summary", nil)
		req = withTenant(req, "tenant-a")
		rec := httptest.NewRecorder()
		server.handleGetComplianceSummary(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)

		var resp ComplianceSummaryResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))

		assert.Equal(t, 1, resp.TotalDevices)
		require.Len(t, resp.ByTenant, 1)
		assert.Equal(t, "tenant-a", resp.ByTenant[0].TenantID)
	})

	t.Run("tenant-A caller with tenant_id=tenant-B param still only sees tenant-A data", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)

		require.NoError(t, server.controllerService.RegisterSteward("s-a", "tenant-a", "addr-a", "online"))
		require.NoError(t, server.controllerService.RegisterSteward("s-b", "tenant-b", "addr-b", "online"))

		req := httptest.NewRequest("GET", "/api/v1/compliance/summary?tenant_id=tenant-b", nil)
		req = withTenant(req, "tenant-a")
		rec := httptest.NewRecorder()
		server.handleGetComplianceSummary(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)

		var resp ComplianceSummaryResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))

		// Query param must be ignored; caller's own tenant scoping is enforced.
		assert.Equal(t, 1, resp.TotalDevices)
		require.Len(t, resp.ByTenant, 1)
		assert.Equal(t, "tenant-a", resp.ByTenant[0].TenantID)
	})

	t.Run("msp-a caller sees descendant tenant stewards", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)
		seedScopeTenants(t, server)

		require.NoError(t, server.controllerService.RegisterSteward("s-a", "msp-a", "addr-a", "online"))
		require.NoError(t, server.controllerService.RegisterSteward("s-child", "client-1", "addr-c", "online"))
		require.NoError(t, server.controllerService.RegisterSteward("s-b", "msp-b", "addr-b", "online"))
		require.NoError(t, server.controllerService.RegisterSteward("s-ab", "msp-ab", "addr-ab", "online"))

		req := httptest.NewRequest("GET", "/api/v1/compliance/summary", nil)
		req = withTenant(req, "msp-a")
		rec := httptest.NewRecorder()
		server.handleGetComplianceSummary(rec, req)

		require.Equal(t, http.StatusOK, rec.Code)

		var resp ComplianceSummaryResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))

		// msp-a and its child client-1 are visible; msp-b is not.
		assert.Equal(t, 2, resp.TotalDevices)
		assert.Len(t, resp.ByTenant, 2)
		tenantIDs := make(map[string]bool)
		for _, bt := range resp.ByTenant {
			tenantIDs[bt.TenantID] = true
		}
		assert.True(t, tenantIDs["msp-a"], "msp-a should be in by_tenant")
		assert.True(t, tenantIDs["client-1"], "client-1 should be in by_tenant")
		assert.False(t, tenantIDs["msp-ab"], "shared-prefix sibling msp-ab must not appear")
		assert.False(t, tenantIDs["msp-b"], "msp-b must not appear")
	})
}

func TestHandleGetTenantComplianceDevices(t *testing.T) {
	t.Parallel()
	get := func(server *Server, key, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", path, nil)
		req.Header.Set("X-API-Key", key)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		return rec
	}
	perms := []string{"compliance:read-summary"}

	t.Run("503 when data provider unavailable", func(t *testing.T) {
		server := setupTestServer(t)
		key := NewEphemeralTestKey(t, server, perms, "tenant-a", 5*time.Minute)
		assert.Equal(t, http.StatusServiceUnavailable, get(server, key, "/api/v1/compliance/tenants/tenant-a/devices").Code)
	})

	t.Run("lists the tenant's devices with status", func(t *testing.T) {
		server, sm := setupComplianceTestServer(t)
		require.NoError(t, server.controllerService.RegisterSteward("s-clean", "tenant-a", "addr-1", "online"))
		require.NoError(t, server.controllerService.RegisterSteward("s-drift", "tenant-a", "addr-2", "online"))
		require.NoError(t, server.controllerService.RegisterSteward("s-other", "tenant-b", "addr-3", "online"))
		storeDNAPair(t, sm, "s-drift", "security:firewall_rules", "on", "off")
		key := NewEphemeralTestKey(t, server, perms, "tenant-a", 5*time.Minute)

		rec := get(server, key, "/api/v1/compliance/tenants/tenant-a/devices")
		require.Equal(t, http.StatusOK, rec.Code)
		var resp TenantComplianceDevicesResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		assert.Equal(t, 2, resp.Total)
		assert.Equal(t, tenantDevicesDefaultLimit, resp.Limit)
		require.Len(t, resp.Devices, 2)
		assert.Equal(t, "s-clean", resp.Devices[0].StewardID)
		assert.Equal(t, "compliant", resp.Devices[0].Status)
		assert.Equal(t, "s-drift", resp.Devices[1].StewardID)
		assert.NotEqual(t, "compliant", resp.Devices[1].Status)
	})

	t.Run("paginates", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)
		for _, id := range []string{"s1", "s2", "s3"} {
			require.NoError(t, server.controllerService.RegisterSteward(id, "tenant-a", "addr-"+id, "online"))
		}
		key := NewEphemeralTestKey(t, server, perms, "tenant-a", 5*time.Minute)

		rec := get(server, key, "/api/v1/compliance/tenants/tenant-a/devices?limit=2&offset=2")
		require.Equal(t, http.StatusOK, rec.Code)
		var resp TenantComplianceDevicesResponse
		require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
		assert.Equal(t, 3, resp.Total)
		require.Len(t, resp.Devices, 1)
		assert.Equal(t, "s3", resp.Devices[0].StewardID)

		assert.Equal(t, http.StatusBadRequest, get(server, key, "/api/v1/compliance/tenants/tenant-a/devices?limit=0").Code)
	})

	t.Run("empty tenant returns an empty list", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)
		key := NewEphemeralTestKey(t, server, perms, "tenant-a", 5*time.Minute)
		rec := get(server, key, "/api/v1/compliance/tenants/tenant-a/devices")
		require.Equal(t, http.StatusOK, rec.Code)
		assert.Contains(t, rec.Body.String(), `"devices":[]`)
	})

	// [REQUIRED TEST]: a caller scoped to tenant A cannot list tenant B's devices.
	t.Run("tenant-A caller cannot list tenant-B devices", func(t *testing.T) {
		server, _ := setupComplianceTestServer(t)
		require.NoError(t, server.controllerService.RegisterSteward("s-b", "tenant-b", "addr-b", "online"))
		key := NewEphemeralTestKey(t, server, perms, "tenant-a", 5*time.Minute)

		rec := get(server, key, "/api/v1/compliance/tenants/tenant-b/devices")
		assert.Equal(t, http.StatusNotFound, rec.Code)
		assert.NotContains(t, rec.Body.String(), "s-b")
	})
}

// ── Last configuration run ───────────────────────────────────────────────────

const (
	runResource = "motd-banner-resource"
	runReason   = "allowed base path does not exist"
)

// openRunStore opens the SQLite steward store at path.
func openRunStore(t *testing.T, path string) business.StewardStore {
	t.Helper()
	store, err := interfaces.CreateStewardStoreFromConfig("sqlite", map[string]interface{}{"path": path})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// runComplianceServer is a controller with one steward of tenant-a over store.
func runComplianceServer(t *testing.T, store business.StewardStore) (*Server, eginterfaces.EntityGraphProvider) {
	t.Helper()
	server, egp := setupComplianceTestServer(t)
	server.stewardStore = store
	require.NoError(t, server.controllerService.RegisterSteward("s-run", "tenant-a", "addr-a", "online"))
	return server, egp
}

func newRunStore(t *testing.T, path string) business.StewardStore {
	t.Helper()
	store := openRunStore(t, path)
	require.NoError(t, store.RegisterSteward(context.Background(), &business.StewardRecord{
		ID: "s-run", TenantID: "tenant-a", Status: business.StewardStatusActive,
	}))
	return store
}

// reportRun feeds a run report in the shape it has after the wire round trip.
func reportRun(t *testing.T, store business.StewardStore, status string, outcomes ...map[string]interface{}) {
	t.Helper()
	raw := make([]interface{}, len(outcomes))
	for i, o := range outcomes {
		raw[i] = o
	}
	service.RecordStewardRun(context.Background(), store, logging.NewNoopLogger(), &controlplaneTypes.Event{
		Type: controlplaneTypes.EventConfigApplied, StewardID: "s-run", Timestamp: time.Now(),
		Details: map[string]interface{}{"status": status, "config_version": "v1", "apply_outcomes": raw,
			"config_id": business.StewardConfigID("tenant-a", "c1")},
	})
}

func failedOutcome() map[string]interface{} {
	return map[string]interface{}{"resource_id": runResource, "module_name": "file", "status": "failed", "error": runReason}
}

func appliedOutcome() map[string]interface{} {
	return map[string]interface{}{"resource_id": "other", "module_name": "file", "status": "applied"}
}

// complianceViews is what the four compliance endpoints and the steward detail answer to
// one caller.
type complianceViews struct {
	status, report, summary, devices, detail *httptest.ResponseRecorder
}

func getComplianceViews(t *testing.T, server *Server, callerTenant string) complianceViews {
	t.Helper()
	key := NewEphemeralTestKey(t, server,
		[]string{"steward:read", "steward:read-compliance", "compliance:read-summary"}, callerTenant, 5*time.Minute)
	get := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1"+path, nil)
		req.Header.Set("X-API-Key", key)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		return rec
	}
	return complianceViews{
		status:  get("/stewards/s-run/compliance"),
		report:  get("/stewards/s-run/compliance/report"),
		summary: get("/compliance/summary"),
		devices: get("/compliance/tenants/" + callerTenant + "/devices"),
		detail:  get("/stewards/s-run"),
	}
}

// assertVerdict checks that all endpoints give want for the one steward, and that the
// steward detail has the list of the report, which it returns.
func assertVerdict(t *testing.T, views complianceViews, want, wantAlert string) ComplianceReportResponse {
	t.Helper()
	decode := func(rec *httptest.ResponseRecorder, into interface{}) {
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), into))
	}
	var status ComplianceStatusResponse
	var report ComplianceReportResponse
	var summary ComplianceSummaryResponse
	var devices TenantComplianceDevicesResponse
	decode(views.status, &status)
	decode(views.report, &report)
	decode(views.summary, &summary)
	decode(views.devices, &devices)

	assert.Equal(t, want, status.Status)
	assert.Equal(t, wantAlert, status.AlertLevel)
	assert.Equal(t, want, report.Status)
	count := func(bucket string) int {
		if bucket == want {
			return 1
		}
		return 0
	}
	assert.Equal(t, count("compliant"), summary.CompliantDevices)
	assert.Equal(t, count("warning"), summary.WarningDevices)
	assert.Equal(t, count("critical"), summary.CriticalDevices)
	require.Len(t, devices.Devices, 1)
	assert.Equal(t, want, devices.Devices[0].Status)

	require.Equal(t, http.StatusOK, views.detail.Code, views.detail.Body.String())
	assert.Equal(t, &StewardComplianceInfo{Status: want, ResourcesNotApplied: report.ResourcesNotApplied,
		ResourcesNotAppliedOmitted: report.ResourcesNotAppliedOmitted}, decodeData[StewardInfo](t, views.detail).Compliance)
	return report
}

// fleetCompliance is the compliance summary, and the status of each listed device by its
// steward ID, for a caller of tenant-a.
func fleetCompliance(t *testing.T, server *Server) (ComplianceSummaryResponse, map[string]string) {
	t.Helper()
	views := getComplianceViews(t, server, "tenant-a")
	require.Equal(t, http.StatusOK, views.summary.Code, views.summary.Body.String())
	require.Equal(t, http.StatusOK, views.devices.Code, views.devices.Body.String())
	var summary ComplianceSummaryResponse
	require.NoError(t, json.Unmarshal(views.summary.Body.Bytes(), &summary))
	var page TenantComplianceDevicesResponse
	require.NoError(t, json.Unmarshal(views.devices.Body.Bytes(), &page))
	assert.Len(t, page.Devices, page.Total)
	statuses := make(map[string]string, len(page.Devices))
	for _, d := range page.Devices {
		statuses[d.StewardID] = d.Status
	}
	return summary, statuses
}

func TestCompliance_LastRun(t *testing.T) {
	t.Parallel()
	wantList := []ResourceNotAppliedResponse{{Resource: runResource, Module: "file", Reason: runReason}}

	t.Run("a failed resource is not compliant and is named", func(t *testing.T) {
		store := newRunStore(t, filepath.Join(t.TempDir(), "stewards.db"))
		server, _ := runComplianceServer(t, store)
		reportRun(t, store, "ERROR", failedOutcome(), appliedOutcome())

		report := assertVerdict(t, getComplianceViews(t, server, "tenant-a"), "warning", "warning")
		assert.Equal(t, wantList, report.ResourcesNotApplied)
		assert.Zero(t, report.ResourcesNotAppliedOmitted)
	})

	t.Run("a failed required module without a resource is named", func(t *testing.T) {
		store := newRunStore(t, filepath.Join(t.TempDir(), "stewards.db"))
		server, _ := runComplianceServer(t, store)
		service.RecordStewardRun(context.Background(), store, logging.NewNoopLogger(), &controlplaneTypes.Event{
			Type: controlplaneTypes.EventConfigApplied, StewardID: "s-run", Timestamp: time.Now(),
			Details: map[string]interface{}{"status": "ERROR", "config_id": business.StewardConfigID("tenant-a", "c1"), "modules": map[string]interface{}{
				"widget": map[string]interface{}{"status": "ERROR", "message": runReason},
			}},
		})

		report := assertVerdict(t, getComplianceViews(t, server, "tenant-a"), "warning", "warning")
		assert.Equal(t, []ResourceNotAppliedResponse{{Module: "widget", Reason: runReason}}, report.ResourcesNotApplied)
	})

	t.Run("a later clean run clears it", func(t *testing.T) {
		store := newRunStore(t, filepath.Join(t.TempDir(), "stewards.db"))
		server, _ := runComplianceServer(t, store)
		reportRun(t, store, "ERROR", failedOutcome())
		assertVerdict(t, getComplianceViews(t, server, "tenant-a"), "warning", "warning")
		reportRun(t, store, "OK", appliedOutcome())

		views := getComplianceViews(t, server, "tenant-a")
		report := assertVerdict(t, views, "compliant", "info")
		assert.Empty(t, report.ResourcesNotApplied)
		assert.Contains(t, views.report.Body.String(), `"resources_not_applied":[]`)
	})

	t.Run("critical drift stays critical with a clean and a failed run", func(t *testing.T) {
		store := newRunStore(t, filepath.Join(t.TempDir(), "stewards.db"))
		server, egp := runComplianceServer(t, store)
		storeDNAPair(t, egp, "s-run", "security:firewall_rules", "on", "off")

		reportRun(t, store, "OK", appliedOutcome())
		assertVerdict(t, getComplianceViews(t, server, "tenant-a"), "critical", "critical")

		reportRun(t, store, "ERROR", failedOutcome())
		assertVerdict(t, getComplianceViews(t, server, "tenant-a"), "critical", "critical")
	})

	t.Run("the verdict survives reopening the stores", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "stewards.db")
		store := newRunStore(t, path)
		server, _ := runComplianceServer(t, store)
		reportRun(t, store, "ERROR", failedOutcome())
		before := assertVerdict(t, getComplianceViews(t, server, "tenant-a"), "warning", "warning")
		require.NoError(t, store.Close())

		restarted, _ := runComplianceServer(t, openRunStore(t, path))
		after := assertVerdict(t, getComplianceViews(t, restarted, "tenant-a"), "warning", "warning")
		assert.Equal(t, before.ResourcesNotApplied, after.ResourcesNotApplied)
		assert.Equal(t, wantList, after.ResourcesNotApplied)
	})

	t.Run("a decommissioned device leaves the totals and the device list", func(t *testing.T) {
		store := newRunStore(t, filepath.Join(t.TempDir(), "stewards.db"))
		server, _ := runComplianceServer(t, store)
		require.NoError(t, store.RegisterSteward(context.Background(), &business.StewardRecord{
			ID: "s-stays", TenantID: "tenant-a", Status: business.StewardStatusActive,
		}))
		require.NoError(t, server.controllerService.RegisterSteward("s-stays", "tenant-a", "addr-b", "online"))
		reportRun(t, store, "ERROR", failedOutcome())

		summary, devices := fleetCompliance(t, server)
		assert.Equal(t, []int{2, 1, 1}, []int{summary.TotalDevices, summary.CompliantDevices, summary.WarningDevices})
		assert.Equal(t, map[string]string{"s-run": "warning", "s-stays": "compliant"}, devices)

		// The peer keeps its own entry of the steward, and only the record tells it of the
		// decommission. The restarted node knows both stewards only from their records.
		peer, _ := runComplianceServer(t, store)
		peer.controllerService.SetStewardStore(store)
		restarted, _ := setupComplianceTestServer(t)
		restarted.stewardStore = store
		restarted.controllerService.SetStewardStore(store)

		require.Equal(t, http.StatusOK, deleteDecommissionSteward(server, "s-run").Code)

		for name, node := range map[string]*Server{"same node": server, "peer": peer, "restarted": restarted} {
			summary, devices = fleetCompliance(t, node)
			assert.Equal(t, []int{1, 1, 0}, []int{summary.TotalDevices, summary.CompliantDevices, summary.WarningDevices}, name)
			require.Len(t, summary.ByTenant, 1, name)
			assert.Equal(t, 1, summary.ByTenant[0].TotalDevices, name)
			assert.Equal(t, map[string]string{"s-stays": "compliant"}, devices, name)
		}
	})

	t.Run("a hidden and a quarantined device stay in the totals and the device list", func(t *testing.T) {
		store := newRunStore(t, filepath.Join(t.TempDir(), "stewards.db"))
		server, _ := runComplianceServer(t, store)
		reportRun(t, store, "ERROR", failedOutcome())
		assertCounted := func() {
			t.Helper()
			summary, devices := fleetCompliance(t, server)
			assert.Equal(t, []int{1, 1}, []int{summary.TotalDevices, summary.WarningDevices})
			assert.Equal(t, map[string]string{"s-run": "warning"}, devices)
		}

		require.NoError(t, store.SetStewardHidden(context.Background(), "s-run", true))
		require.NoError(t, server.controllerService.SetStewardHidden("s-run", true))
		assertCounted()

		require.NoError(t, store.UpdateStewardStatus(context.Background(), "s-run", business.StewardStatus("quarantined")))
		require.NoError(t, server.controllerService.UpdateStewardStatus("s-run", "quarantined"))
		assertCounted()
	})

	t.Run("another tenant sees nothing of the run", func(t *testing.T) {
		store := newRunStore(t, filepath.Join(t.TempDir(), "stewards.db"))
		server, _ := runComplianceServer(t, store)
		reportRun(t, store, "ERROR", failedOutcome())
		assertVerdict(t, getComplianceViews(t, server, "tenant-a"), "warning", "warning")

		key := NewEphemeralTestKey(t, server, []string{"compliance:read-summary"}, "tenant-b", 5*time.Minute)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/compliance/tenants/tenant-a/devices", nil)
		req.Header.Set("X-API-Key", key)
		foreign := httptest.NewRecorder()
		server.router.ServeHTTP(foreign, req)
		assert.Equal(t, http.StatusNotFound, foreign.Code)

		views := getComplianceViews(t, server, "tenant-b")
		assert.Equal(t, http.StatusNotFound, views.status.Code)
		assert.Equal(t, http.StatusNotFound, views.report.Code)
		assert.Equal(t, http.StatusNotFound, views.detail.Code)
		require.Equal(t, http.StatusOK, views.summary.Code)
		require.Equal(t, http.StatusOK, views.devices.Code)
		var summary ComplianceSummaryResponse
		require.NoError(t, json.Unmarshal(views.summary.Body.Bytes(), &summary))
		assert.Zero(t, summary.TotalDevices)
		for _, rec := range []*httptest.ResponseRecorder{foreign, views.status, views.report, views.summary, views.devices, views.detail} {
			assert.NotContains(t, rec.Body.String(), runResource)
			assert.NotContains(t, rec.Body.String(), runReason)
			assert.NotContains(t, rec.Body.String(), "s-run")
		}
	})

	t.Run("the new tenant of a moved steward reads no detail of the run", func(t *testing.T) {
		store := newRunStore(t, filepath.Join(t.TempDir(), "stewards.db"))
		server, _ := runComplianceServer(t, store)
		reportRun(t, store, "ERROR", failedOutcome())
		require.NoError(t, store.UpdateStewardTenant(context.Background(), "s-run", "tenant-a", "tenant-b"))

		// This node's entry names the old tenant until the move has updated it too.
		before := getComplianceViews(t, server, "tenant-a")
		assert.Equal(t, http.StatusNotFound, before.report.Code)
		assert.NotContains(t, before.detail.Body.String(), runResource)
		assert.Equal(t, &StewardComplianceInfo{Error: "unavailable"}, server.stewardDetailCompliance(
			withPrincipal(httptest.NewRequest(http.MethodGet, "/", nil),
				&Principal{ID: "reader", TenantID: "tenant-a", Permissions: []string{"steward:read-compliance"}}),
			&service.StewardInfo{ID: "s-run", TenantID: "tenant-a"}), "the steward left the tenant after the authorization")

		require.NoError(t, server.controllerService.UpdateStewardTenant("s-run", "tenant-b"))
		report := assertVerdict(t, getComplianceViews(t, server, "tenant-b"), "warning", "warning")
		assert.Empty(t, report.ResourcesNotApplied)
		assert.Equal(t, 1, report.ResourcesNotAppliedOmitted)

		// A run of the previous tenant's configuration, reported after the move.
		event := &controlplaneTypes.Event{
			Type: controlplaneTypes.EventConfigApplied, StewardID: "s-run", Timestamp: time.Now(),
			Details: map[string]interface{}{"status": "ERROR", "apply_outcomes": []interface{}{failedOutcome()},
				"config_id": business.StewardConfigID("tenant-a", "c1"), "message": runReason},
		}
		record := func() ComplianceReportResponse {
			event.Timestamp = event.Timestamp.Add(time.Minute)
			service.RecordStewardRun(context.Background(), store, logging.NewNoopLogger(), event)
			return assertVerdict(t, getComplianceViews(t, server, "tenant-b"), "warning", "warning")
		}
		report = record()
		assert.Empty(t, report.ResourcesNotApplied)
		assert.Equal(t, 1, report.ResourcesNotAppliedOmitted)

		event.Details["config_id"] = business.StewardConfigID("tenant-b", "c1")
		report = record()
		assert.Len(t, report.ResourcesNotApplied, 1)
		assert.Zero(t, report.ResourcesNotAppliedOmitted)
	})

	t.Run("a report that does not state its configuration gives only the number", func(t *testing.T) {
		store := newRunStore(t, filepath.Join(t.TempDir(), "stewards.db"))
		server, _ := runComplianceServer(t, store)
		service.RecordStewardRun(context.Background(), store, logging.NewNoopLogger(), &controlplaneTypes.Event{
			Type: controlplaneTypes.EventConfigApplied, StewardID: "s-run", TenantID: "tenant-a", Timestamp: time.Now(),
			Details: map[string]interface{}{"status": "ERROR", "apply_outcomes": []interface{}{failedOutcome()}},
		})

		report := assertVerdict(t, getComplianceViews(t, server, "tenant-a"), "warning", "warning")
		assert.Empty(t, report.ResourcesNotApplied)
		assert.Equal(t, 1, report.ResourcesNotAppliedOmitted)
	})

	t.Run("a node that never served the steward gives the same answers", func(t *testing.T) {
		store := newRunStore(t, filepath.Join(t.TempDir(), "stewards.db"))
		server, _ := setupComplianceTestServer(t)
		server.stewardStore = store
		server.controllerService.SetStewardStore(store)
		reportRun(t, store, "ERROR", failedOutcome())

		report := assertVerdict(t, getComplianceViews(t, server, "tenant-a"), "warning", "warning")
		assert.Len(t, report.ResourcesNotApplied, 1)

		other := getComplianceViews(t, server, "tenant-b")
		assert.Equal(t, http.StatusNotFound, other.status.Code)
		assert.Equal(t, http.StatusNotFound, other.report.Code)
		assert.Equal(t, http.StatusNotFound, other.detail.Code)
		assert.NotContains(t, other.report.Body.String(), runResource)
		assert.NotContains(t, other.detail.Body.String(), runResource)

		// A record without a tenant is not root's own, and a store fault is not a 404.
		require.NoError(t, store.RegisterSteward(context.Background(), &business.StewardRecord{ID: "s-bare", DeviceID: "bare"}))
		get := func() int {
			rec := httptest.NewRecorder()
			_, ok := server.recordedSteward(rec, httptest.NewRequest(http.MethodGet, "/", nil), "s-bare", "test")
			require.False(t, ok)
			return rec.Code
		}
		assert.Equal(t, http.StatusNotFound, get())
		require.NoError(t, store.Close())
		assert.Equal(t, http.StatusInternalServerError, get())
	})

	t.Run("no report keeps the drift verdict", func(t *testing.T) {
		store := newRunStore(t, filepath.Join(t.TempDir(), "stewards.db"))
		server, _ := runComplianceServer(t, store)

		report := assertVerdict(t, getComplianceViews(t, server, "tenant-a"), "compliant", "info")
		assert.Empty(t, report.ResourcesNotApplied)
	})

	t.Run("a steward without a durable record keeps the drift verdict", func(t *testing.T) {
		server, _ := runComplianceServer(t, openRunStore(t, filepath.Join(t.TempDir(), "stewards.db")))
		assertVerdict(t, getComplianceViews(t, server, "tenant-a"), "compliant", "info")
	})

	t.Run("a store that fails to read gives 500", func(t *testing.T) {
		store := newRunStore(t, filepath.Join(t.TempDir(), "stewards.db"))
		server, _ := runComplianceServer(t, store)
		require.NoError(t, store.Close())

		views := getComplianceViews(t, server, "tenant-a")
		for _, rec := range []*httptest.ResponseRecorder{views.status, views.report, views.summary, views.devices} {
			assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
			assert.NotContains(t, rec.Body.String(), "compliant")
		}
		require.Equal(t, http.StatusOK, views.detail.Code, "the rest of the detail is still answered")
		assert.Equal(t, &StewardComplianceInfo{Error: "unavailable"}, decodeData[StewardInfo](t, views.detail).Compliance)
	})

	t.Run("status ERROR without outcomes is a warning with an empty list", func(t *testing.T) {
		store := newRunStore(t, filepath.Join(t.TempDir(), "stewards.db"))
		server, _ := runComplianceServer(t, store)
		reportRun(t, store, "ERROR")

		views := getComplianceViews(t, server, "tenant-a")
		assertVerdict(t, views, "warning", "warning")
		assert.Contains(t, views.report.Body.String(), `"resources_not_applied":[]`)
	})
}

// TestGetSteward_ComplianceGate: the steward detail shows the verdict only to a caller that
// GET /stewards/{id}/compliance/report would answer, and otherwise the reason alone.
func TestGetSteward_ComplianceGate(t *testing.T) {
	t.Parallel()
	failedRunServer := func(t *testing.T) (*Server, business.StewardStore) {
		store := newRunStore(t, filepath.Join(t.TempDir(), "stewards.db"))
		server, _ := runComplianceServer(t, store)
		reportRun(t, store, "ERROR", failedOutcome())
		return server, store
	}
	get := func(t *testing.T, server *Server, path string, permissions ...string) *httptest.ResponseRecorder {
		key := NewEphemeralTestKey(t, server, permissions, "tenant-a", 5*time.Minute)
		req := httptest.NewRequest(http.MethodGet, "/api/v1"+path, nil)
		req.Header.Set("X-API-Key", key)
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		return rec
	}
	assertOnlyError := func(t *testing.T, rec *httptest.ResponseRecorder, code string) {
		t.Helper()
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), `"compliance":{"error":"`+code+`"}`)
		assert.NotContains(t, rec.Body.String(), runResource)
		assert.NotContains(t, rec.Body.String(), runReason)
	}

	t.Run("without the permission", func(t *testing.T) {
		server, _ := failedRunServer(t)
		assertOnlyError(t, get(t, server, "/stewards/s-run", "steward:read"), "not_permitted")
	})

	t.Run("without the permission on a node that never served the steward", func(t *testing.T) {
		store := newRunStore(t, filepath.Join(t.TempDir(), "stewards.db"))
		server, _ := setupComplianceTestServer(t)
		server.stewardStore = store
		server.controllerService.SetStewardStore(store)
		reportRun(t, store, "ERROR", failedOutcome())
		assertOnlyError(t, get(t, server, "/stewards/s-run", "steward:read"), "not_permitted")
	})

	t.Run("the tenant asks for a stronger sign-in", func(t *testing.T) {
		server, _ := failedRunServer(t)
		policies := newTestAssurancePolicyStore()
		server.SetAssurancePolicyStore(policies)
		server.SetTenantStore(newTestTenantStoreWithPath(map[string][]string{"tenant-a": {"tenant-a"}}))
		strong := int(session.AssuranceStrong)
		require.NoError(t, policies.SetPolicy(t.Context(), &business.AssurancePolicy{TenantID: "tenant-a",
			Overrides: []business.AssurancePolicyOverride{{PermissionID: "steward:read-compliance", MinOverride: &strong}}}))

		assert.Equal(t, http.StatusForbidden, get(t, server, "/stewards/s-run/compliance/report", "steward:read-compliance").Code)
		assertOnlyError(t, get(t, server, "/stewards/s-run", "steward:read", "steward:read-compliance"), "assurance_required")

		server.SetAssurancePolicyStore(errorAssurancePolicyStore{})
		withheld := server.stewardDetailCompliance(withPrincipal(httptest.NewRequest(http.MethodGet, "/", nil),
			&Principal{ID: "reader", TenantID: "tenant-a", Permissions: []string{"steward:read-compliance"}}),
			&service.StewardInfo{ID: "s-run", TenantID: "tenant-a"})
		assert.Equal(t, &StewardComplianceInfo{Error: "unavailable"}, withheld, "a requirement that cannot be read withholds the verdict")
	})

	t.Run("the tenant asks for a tap", func(t *testing.T) {
		server, _ := failedRunServer(t)
		policies := newTestAssurancePolicyStore()
		server.SetAssurancePolicyStore(policies)
		server.SetTenantStore(newTestTenantStoreWithPath(map[string][]string{"tenant-a": {"tenant-a"}}))
		require.NoError(t, policies.SetPolicy(t.Context(), &business.AssurancePolicy{TenantID: "tenant-a",
			Overrides: []business.AssurancePolicyOverride{{PermissionID: "steward:read-compliance", RequireUserPresence: true}}}))
		detail := func(p *Principal) *StewardComplianceInfo {
			p.TenantID, p.Permissions = "tenant-a", []string{"steward:read-compliance"}
			return server.stewardDetailCompliance(withPrincipal(httptest.NewRequest(http.MethodGet, "/", nil), p),
				&service.StewardInfo{ID: "s-run", TenantID: "tenant-a"})
		}
		assert.Equal(t, &StewardComplianceInfo{Error: "assurance_required"}, detail(&Principal{ID: "tech", Assurance: session.AssuranceStrong}))
		// The report's gate asks no tap of a script relay whose list names the permission.
		assert.Equal(t, "warning", detail(&Principal{ID: "relay", Channel: AuthChannelRelay, Assurance: session.AssuranceMachine}).Status)
	})

	t.Run("the time limit has passed", func(t *testing.T) {
		server, _ := failedRunServer(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		req := withPrincipal(httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx),
			&Principal{ID: "reader", TenantID: "tenant-a", Permissions: []string{"steward:read-compliance"}})
		assert.Equal(t, &StewardComplianceInfo{Error: "unavailable"},
			server.stewardDetailCompliance(req, &service.StewardInfo{ID: "s-run", TenantID: "tenant-a"}))
	})

	t.Run("without a data provider", func(t *testing.T) {
		server, _ := failedRunServer(t)
		server.dataProvider = nil
		assertOnlyError(t, get(t, server, "/stewards/s-run", "steward:read", "steward:read-compliance"), "unavailable")
	})

	t.Run("a record without a tenant", func(t *testing.T) {
		server, store := failedRunServer(t)
		require.NoError(t, store.RegisterSteward(t.Context(), &business.StewardRecord{ID: "s-bare", DeviceID: "bare"}))
		rec, err := store.GetSteward(t.Context(), "s-bare")
		require.NoError(t, err)
		w := httptest.NewRecorder()
		server.writeStewardFromDurableRecord(w, asRootOperator(httptest.NewRequest(http.MethodGet, "/", nil),
			boundRootOperator("detail-bare"), nil), rec)
		assertOnlyError(t, w, "unavailable")
	})

	t.Run("the list has no compliance", func(t *testing.T) {
		server, _ := failedRunServer(t)
		rec := get(t, server, "/stewards", "steward:read", "steward:list", "steward:read-compliance")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "s-run")
		assert.NotContains(t, rec.Body.String(), `"compliance"`)
	})
}
