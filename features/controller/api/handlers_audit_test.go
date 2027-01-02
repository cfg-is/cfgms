// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// auditResp mirrors the envelope returned by handleListAuditEntries.
type auditResp struct {
	Data struct {
		Entries []*business.AuditEntry `json:"entries"`
		HasMore bool                   `json:"has_more"`
	} `json:"data"`
}

// getAuditEntries performs GET /api/v1/audit/entries with the given tenant and optional query params.
func getAuditEntries(server *Server, tenantID, query string) *httptest.ResponseRecorder {
	url := "/api/v1/audit/entries"
	if query != "" {
		url += "?" + query
	}
	req := httptest.NewRequest(http.MethodGet, url, nil)
	if tenantID != "" {
		req = req.WithContext(context.WithValue(req.Context(), ctxkeys.TenantID, tenantID))
	}
	rec := httptest.NewRecorder()
	server.handleListAuditEntries(rec, req)
	return rec
}

// recordAndFlush records an audit event and flushes the manager so the entry reaches the store.
func recordAndFlush(t *testing.T, mgr *audit.Manager, event *audit.AuditEventBuilder) {
	t.Helper()
	require.NoError(t, mgr.RecordEvent(context.Background(), event))
	require.NoError(t, mgr.Flush(context.Background()))
}

func TestHandleListAuditEntries_HappyPath(t *testing.T) {
	server := setupTestServer(t)

	recordAndFlush(t, server.auditManager, audit.NewEventBuilder().
		Tenant("tenant-a").
		Type(business.AuditEventConfiguration).
		Action("update").
		User("user-1", business.AuditUserTypeHuman).
		Resource("config/dns", "res-1", "").
		Result(business.AuditResultSuccess).
		Severity(business.AuditSeverityLow),
	)

	rec := getAuditEntries(server, "tenant-a", "")
	require.Equal(t, http.StatusOK, rec.Code)

	var resp auditResp
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.NotEmpty(t, resp.Data.Entries, "expected at least one audit entry")
	for _, e := range resp.Data.Entries {
		assert.Equal(t, "tenant-a", e.TenantID, "all entries must belong to tenant-a")
	}
}

func TestHandleListAuditEntries_EmptyResult(t *testing.T) {
	server := setupTestServer(t)

	rec := getAuditEntries(server, "tenant-no-data", "")
	require.Equal(t, http.StatusOK, rec.Code)

	var resp auditResp
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	// Empty slice or nil both satisfy: no entries for an unknown tenant.
	assert.Empty(t, resp.Data.Entries)
	assert.False(t, resp.Data.HasMore)
}

func TestHandleListAuditEntries_ModulePrefixFilter(t *testing.T) {
	server := setupTestServer(t)

	// Seed two entries: one with hyperv/ prefix, one without.
	recordAndFlush(t, server.auditManager, audit.NewEventBuilder().
		Tenant("tenant-b").
		Type(business.AuditEventConfiguration).
		Action("New-VM").
		User("system", business.AuditUserTypeSystem).
		Resource("hyperv/New-VM", "vm-001", "").
		Result(business.AuditResultSuccess).
		Severity(business.AuditSeverityLow),
	)
	recordAndFlush(t, server.auditManager, audit.NewEventBuilder().
		Tenant("tenant-b").
		Type(business.AuditEventConfiguration).
		Action("set").
		User("system", business.AuditUserTypeSystem).
		Resource("config", "cfg-001", "").
		Result(business.AuditResultSuccess).
		Severity(business.AuditSeverityLow),
	)

	rec := getAuditEntries(server, "tenant-b", "module=hyperv")
	require.Equal(t, http.StatusOK, rec.Code)

	var resp auditResp
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	require.Len(t, resp.Data.Entries, 1, "only the hyperv/ entry must be returned")
	assert.Equal(t, "hyperv/New-VM", resp.Data.Entries[0].ResourceType)
}

func TestHandleListAuditEntries_AuditManagerNil_Returns503(t *testing.T) {
	server := setupTestServer(t)
	server.auditManager = nil

	rec := getAuditEntries(server, "tenant-a", "")
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)

	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "AUDIT_NOT_AVAILABLE", resp.Error.Code)
}

// TestHandleListAuditEntries_CrossTenantIsolation is the REQUIRED cross-tenant isolation test.
// It stores entries under two different tenants and asserts that a request authenticated as
// tenant A only returns tenant A's entries — no tenant B entries appear.
func TestHandleListAuditEntries_CrossTenantIsolation(t *testing.T) {
	server := setupTestServer(t)

	// Seed entries for both tenants.
	recordAndFlush(t, server.auditManager, audit.NewEventBuilder().
		Tenant("tenant-a").
		Type(business.AuditEventConfiguration).
		Action("create").
		User("user-a", business.AuditUserTypeHuman).
		Resource("config/a", "a-1", "").
		Result(business.AuditResultSuccess).
		Severity(business.AuditSeverityLow),
	)
	recordAndFlush(t, server.auditManager, audit.NewEventBuilder().
		Tenant("tenant-b").
		Type(business.AuditEventConfiguration).
		Action("delete").
		User("user-b", business.AuditUserTypeHuman).
		Resource("config/b", "b-1", "").
		Result(business.AuditResultSuccess).
		Severity(business.AuditSeverityLow),
	)

	// Request as tenant-a — must only see tenant-a's entries.
	rec := getAuditEntries(server, "tenant-a", "")
	require.Equal(t, http.StatusOK, rec.Code)

	var resp auditResp
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))

	for _, e := range resp.Data.Entries {
		assert.Equal(t, "tenant-a", e.TenantID,
			"tenant-a request must not expose tenant-b entry: %s", e.ID)
	}

	// Confirm at least one tenant-a entry is present.
	found := false
	for _, e := range resp.Data.Entries {
		if e.TenantID == "tenant-a" {
			found = true
			break
		}
	}
	assert.True(t, found, "tenant-a entry must be present in the response")
}

func TestHandleListAuditEntries_InvalidQueryParamsIgnored(t *testing.T) {
	server := setupTestServer(t)

	// Non-numeric limit and offset should be silently ignored (defaults used).
	rec := getAuditEntries(server, "tenant-a", "limit=notanumber&offset=bad")
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestHandleListAuditEntries_LimitClamped(t *testing.T) {
	server := setupTestServer(t)

	// limit > 500 should be silently clamped to 500; request must succeed.
	rec := getAuditEntries(server, "tenant-a", "limit=9999")
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestHandleListAuditEntries_OffsetAndLimitForwarded(t *testing.T) {
	server := setupTestServer(t)

	// With no data, just verify the request parses fine and returns 200.
	rec := getAuditEntries(server, "tenant-a", "offset=10&limit=5")
	assert.Equal(t, http.StatusOK, rec.Code)
}

// TestHandleListAuditEntries_EmptyResult_NeverNull verifies that when the underlying
// storage returns a nil slice (as FlatFileAuditStore does for an unknown tenant), the
// API handler serializes "entries" as [] rather than null. A nil slice marshals as JSON null,
// which crashes client-side .map() calls. The fix is a nil-guard in handlers_audit.go
// immediately before writeSuccessResponse, mirroring the existing pattern in handlers_configs.go.
func TestHandleListAuditEntries_EmptyResult_NeverNull(t *testing.T) {
	server := setupTestServer(t)

	rec := getAuditEntries(server, "tenant-no-data-null-guard", "")
	require.Equal(t, http.StatusOK, rec.Code)

	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))

	var dataObj struct {
		Entries json.RawMessage `json:"entries"`
		HasMore bool            `json:"has_more"`
	}
	require.NoError(t, json.Unmarshal(raw["data"], &dataObj))
	assert.Equal(t, json.RawMessage("[]"), dataObj.Entries,
		"empty entries must serialize as [] not null")
	assert.False(t, dataObj.HasMore)
}

// TestHandleListAuditEntries_HasMore_True verifies that has_more is true when the
// underlying store contains more rows than the requested limit (limit+1 technique).
func TestHandleListAuditEntries_HasMore_True(t *testing.T) {
	server := setupTestServer(t)

	// Seed 3 entries; request limit=2 — the handler fetches 3 (limit+1), sees all
	// 3, trims to 2, and sets has_more=true.
	for i := range 3 {
		recordAndFlush(t, server.auditManager, audit.NewEventBuilder().
			Tenant("tenant-hasmore").
			Type(business.AuditEventConfiguration).
			Action("op").
			User("sys", business.AuditUserTypeSystem).
			Resource("config", string(rune('a'+i)), "").
			Result(business.AuditResultSuccess).
			Severity(business.AuditSeverityLow),
		)
	}

	rec := getAuditEntries(server, "tenant-hasmore", "limit=2")
	require.Equal(t, http.StatusOK, rec.Code)

	var resp auditResp
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Len(t, resp.Data.Entries, 2, "response must be trimmed to requested limit")
	assert.True(t, resp.Data.HasMore, "has_more must be true when more rows exist")
}

// TestHandleListAuditEntries_HasMore_False_ExactPageBoundary verifies that has_more
// is false when the result set ends exactly on a page boundary (no false positive).
// This is the bug the limit+1 technique fixes: the old heuristic
// (entries.length >= PAGE_SIZE) returned true here incorrectly.
func TestHandleListAuditEntries_HasMore_False_ExactPageBoundary(t *testing.T) {
	server := setupTestServer(t)

	// Seed exactly 2 entries; request limit=2 — the handler fetches 3 (limit+1),
	// gets back 2 (storage has no more), and sets has_more=false.
	for i := range 2 {
		recordAndFlush(t, server.auditManager, audit.NewEventBuilder().
			Tenant("tenant-exactpage").
			Type(business.AuditEventConfiguration).
			Action("op").
			User("sys", business.AuditUserTypeSystem).
			Resource("config", string(rune('a'+i)), "").
			Result(business.AuditResultSuccess).
			Severity(business.AuditSeverityLow),
		)
	}

	rec := getAuditEntries(server, "tenant-exactpage", "limit=2")
	require.Equal(t, http.StatusOK, rec.Code)

	var resp auditResp
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Len(t, resp.Data.Entries, 2, "all rows must be returned")
	assert.False(t, resp.Data.HasMore, "has_more must be false when result ends exactly on page boundary")
}

// TestHandleListAuditEntries_QueryEntriesError_SanitizesErrorLog guards Issue
// #4073 site 1: handleListAuditEntries logged "error", err bare, so an error
// message carrying attacker-influenced content (surfaced through a gRPC, store,
// or decode failure) reached the logger unsanitized. This must fail if the
// sanitization is ever reverted.
func TestHandleListAuditEntries_QueryEntriesError_SanitizesErrorLog(t *testing.T) {
	// The logger is injected at construction, never assigned onto a running
	// server: New() starts startCliLoginRequestSweep, whose goroutine reads
	// s.logger, so a later `server.logger = ...` is a data race under -race.
	capLogger := &capturingLogger{}
	server := setupTestServerWithLogger(t, capLogger)

	const ctrlPayload = "store failure\nInjected: fake log line\rtrailer"
	failingStore := newTestFailingAuditStore(t, errors.New(ctrlPayload))

	auditMgr, err := audit.NewManager(failingStore, "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = auditMgr.Stop(context.Background()) })
	server.auditManager = auditMgr

	rec := getAuditEntries(server, "tenant-a", "")
	require.Equal(t, http.StatusInternalServerError, rec.Code)

	errorValues := capLogger.loggedValuesForKey("error")
	require.NotEmpty(t, errorValues, "expected the error log call to have fired")
	for _, v := range errorValues {
		assert.NotContains(t, v, "\n", "raw newline from the store error reached the logger unsanitized")
		assert.NotContains(t, v, "\r", "raw carriage return from the store error reached the logger unsanitized")
	}
}

// useDatedAuditEntries points the server at its own real audit store and writes one
// entry for tenantID at each given time, with the action "dated-<index>".
func useDatedAuditEntries(t *testing.T, server *Server, tenantID string, times ...time.Time) {
	t.Helper()
	ctx := context.Background()
	store := pkgtesting.SetupTestStorage(t).GetAuditStore()
	mgr, err := audit.NewManager(store, "controller")
	require.NoError(t, err)
	t.Cleanup(func() { _ = mgr.Stop(context.Background()) })
	server.auditManager = mgr
	for i, ts := range times {
		require.NoError(t, store.StoreAuditEntry(ctx, &business.AuditEntry{
			ID: fmt.Sprintf("dated-%d", i), TenantID: tenantID, Timestamp: ts, SequenceNumber: uint64(i + 1),
			EventType: business.AuditEventConfiguration, Action: fmt.Sprintf("dated-%d", i),
			Result: business.AuditResultSuccess, Severity: business.AuditSeverityLow,
			UserID: "user-1", UserType: business.AuditUserTypeHuman, ResourceType: "config/dns", ResourceID: "res-1",
		}))
	}
}

func auditActions(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp auditResp
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	actions := make([]string, 0, len(resp.Data.Entries))
	for _, e := range resp.Data.Entries {
		actions = append(actions, e.Action)
	}
	sort.Strings(actions)
	return actions
}

// requireBadTimeBound asserts a 400 VALIDATION_ERROR that names param and RFC 3339,
// does not echo the rejected value, and carries no entries.
func requireBadTimeBound(t *testing.T, rec *httptest.ResponseRecorder, param, rejected string) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	var errResp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
	require.NotNil(t, errResp.Error)
	assert.Equal(t, "VALIDATION_ERROR", errResp.Error.Code)
	assert.Contains(t, errResp.Error.Message, param, "message names %s", param)
	assert.Contains(t, errResp.Error.Message, "RFC 3339")
	assert.NotContains(t, errResp.Error.Message, rejected, "the rejected value is not echoed")
	assert.NotContains(t, rec.Body.String(), "dated-", "no entries in a refusal")
	assert.NotContains(t, rec.Body.String(), `"entries"`, "no entries in a refusal")
}

// A since or until value that is not RFC 3339 is refused, never ignored: an ignored
// bound would answer with entries from outside the period the caller asked for.
func TestHandleListAuditEntries_TimeBounds(t *testing.T) {
	// Whole-hour times inside the store's retention window, ten hours apart.
	base := time.Now().UTC().Truncate(time.Hour).Add(-30 * time.Hour)
	at := func(hours int) time.Time { return base.Add(time.Duration(hours) * time.Hour) }
	rfc := func(ts time.Time) string { return url.QueryEscape(ts.Format(time.RFC3339)) }
	server := setupTestServer(t)
	useDatedAuditEntries(t, server, "tenant-a", at(0), at(10), at(20))

	for _, c := range []struct{ query, param, rejected string }{
		{"since=2026-12-22", "since", "2026-12-22"},
		{"since=not-a-date", "since", "not-a-date"},
		{"until=2026-13-45", "until", "2026-13-45"},
		{"since=" + rfc(at(5)) + "&until=yesterday", "until", "yesterday"},
		{"since=" + url.QueryEscape("2026-01-15 00:00:00") + "&until=" + rfc(at(15)), "since", "2026-01-15 00:00:00"},
		// A repeated bound is refused, also when one of the values is empty or valid.
		{"since=&since=garbage", "since", "garbage"},
		{"until=" + rfc(at(15)) + "&until=garbage", "until", "garbage"},
		{"since=" + rfc(at(5)) + "&since=" + rfc(at(15)), "since", rfc(at(15))},
		// A pair the query parser would drop must not read as no bound.
		{"until=" + rfc(at(5)) + ";", "until", ";"},
		{"until=" + rfc(at(5)) + "%zz", "until", "%zz"},
		{"limit=5&since%=" + rfc(at(5)), "since", "%="},
	} {
		t.Run(c.query, func(t *testing.T) {
			requireBadTimeBound(t, getAuditEntries(server, "tenant-a", c.query), c.param, c.rejected)
		})
	}

	assert.Equal(t, []string{"dated-1"},
		auditActions(t, getAuditEntries(server, "tenant-a", "since="+rfc(at(5))+"&until="+rfc(at(15)))))
	// Both bounds are inclusive.
	assert.Equal(t, []string{"dated-1"},
		auditActions(t, getAuditEntries(server, "tenant-a", "since="+rfc(at(10))+"&until="+rfc(at(10)))))
	// An offset other than Z names the same instant.
	plusTwo := time.FixedZone("plus-two", 2*60*60)
	assert.Equal(t, []string{"dated-1", "dated-2"},
		auditActions(t, getAuditEntries(server, "tenant-a", "since="+rfc(at(5).In(plusTwo)))))
	assert.Equal(t, []string{"dated-0"},
		auditActions(t, getAuditEntries(server, "tenant-a", "until="+rfc(at(5)))))
	// An empty bound is no bound, as before.
	assert.Equal(t, []string{"dated-0", "dated-1", "dated-2"},
		auditActions(t, getAuditEntries(server, "tenant-a", "since=&until=")))
}

// The root boundary path is refused the same way, before any source is read.
func TestRootAuditEntries_BadTimeBoundRefused(t *testing.T) {
	f := newRAFixture(t)
	f.record(t, testRootTenantID, business.AuditEventConfiguration, "dated-root", business.AuditResultSuccess)

	rec, _ := f.list(t, "since=2026-12-22")
	requireBadTimeBound(t, rec, "since", "2026-12-22")
	rec, _ = f.list(t, "until=2026-13-45")
	requireBadTimeBound(t, rec, "until", "2026-13-45")

	_, resp := f.list(t, "since=2000-01-01T00:00:00Z")
	assert.Contains(t, raKeys(resp), testRootTenantID+"|dated-root")
	_, resp = f.list(t, "until=2000-01-01T00:00:00Z")
	assert.NotContains(t, raKeys(resp), testRootTenantID+"|dated-root")
}
