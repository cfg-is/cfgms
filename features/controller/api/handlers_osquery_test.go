// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	stewardosquery "github.com/cfgis/cfgms/features/controller/osquery"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/pkg/session"
)

// ---- Test doubles -----------------------------------------------------------

// stubOsqueryDispatcher is a real (non-mock) dispatcher that carries a fixed
// response. It records calls for assertion without expectations (not a mock).
// handleOsqueryQuery fans out to stewards concurrently, so calls is guarded by
// mu — every test exercising more than one target steward hits this
// concurrently (verified by `go test -race`).
type stubOsqueryDispatcher struct {
	rows []map[string]string
	err  error

	mu    sync.Mutex
	calls []osqueryDispatchCall
}

type osqueryDispatchCall struct {
	stewardID string
	query     *osquerymodule.CheckedQuery
	budget    *stewardosquery.Budget
}

// answerWith returns an answer with rows. Every row must have the same columns.
func answerWith(rows []map[string]string) *stewardosquery.Answer {
	answer := &stewardosquery.Answer{}
	if len(rows) > 0 {
		answer.Columns = slices.Sorted(maps.Keys(rows[0]))
	}
	for _, row := range rows {
		values := make([]string, len(answer.Columns))
		for i, column := range answer.Columns {
			values[i] = row[column]
		}
		answer.Rows = append(answer.Rows, values)
	}
	return answer
}

// UnmarshalJSON reads the rows of a response back. Only the tests decode a response.
func (t *osqueryTable) UnmarshalJSON(data []byte) error {
	var rows []map[string]string
	if err := json.Unmarshal(data, &rows); err != nil {
		return err
	}
	answer := answerWith(rows)
	*t = osqueryTable{columns: answer.Columns, rows: answer.Rows}
	return nil
}

func (d *stubOsqueryDispatcher) QuerySteward(_ context.Context, stewardID string, query *osquerymodule.CheckedQuery, openings *stewardosquery.Openings, budget *stewardosquery.Budget) (*stewardosquery.Answer, error) {
	d.mu.Lock()
	d.calls = append(d.calls, osqueryDispatchCall{stewardID: stewardID, query: query, budget: budget})
	d.mu.Unlock()
	if d.err != nil {
		return nil, d.err
	}
	return answerWith(d.rows), nil
}

// partialOsqueryDispatcher fails for a specific steward and succeeds for all others.
type partialOsqueryDispatcher struct {
	failSteward string
	failErr     error
	rows        []map[string]string
}

func (d *partialOsqueryDispatcher) QuerySteward(_ context.Context, stewardID string, _ *osquerymodule.CheckedQuery, _ *stewardosquery.Openings, _ *stewardosquery.Budget) (*stewardosquery.Answer, error) {
	if stewardID == d.failSteward {
		return nil, d.failErr
	}
	return answerWith(d.rows), nil
}

// ---- Helpers ----------------------------------------------------------------

// osqueryStrongPrincipal returns a Strong-assurance principal for testing
// AssuranceStrong + RequireUserPresence gates on POST /api/v1/osquery/query.
func osqueryStrongPrincipal() *Principal {
	return &Principal{
		ID:            "cert-admin",
		Name:          "mtls-cert:cert-admin",
		Assurance:     session.AssuranceStrong,
		CertSerial:    "test-serial",
		ImplicitAdmin: true,
	}
}

// makeOsqueryRequest builds a POST /api/v1/osquery/query request with a strong
// principal and a fresh single-use presence token (osquery:execute requires both).
func makeOsqueryRequest(t *testing.T, s *Server, body interface{}, principal *Principal) *http.Request {
	t.Helper()
	bodyBytes, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/osquery/query", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(context.WithValue(withCallerTenant(req.Context(), principal.TenantID), principalContextKey, principal))
	// Inject presence token: osquery:execute carries RequireUserPresence: true.
	token := mintPresenceTokenFor(t, s, principal.ID, req, "osquery:execute")
	req.Header.Set(presenceTokenHeader, token)
	return req
}

// linuxDNA is the operating system of the stewards in the test fleets. A query is
// checked for the platform of its steward, so a steward without one gets none.
var linuxDNA = map[string]string{"os": "linux"}

// fleetWithStewardIDs builds a fleet.FleetQuery backed by stewards with the given IDs.
func fleetWithStewardIDs(ids ...string) fleet.FleetQuery {
	data := make([]fleet.StewardData, len(ids))
	for i, id := range ids {
		data[i] = fleet.StewardData{
			ID:       id,
			TenantID: "root",
			Status:   "online",

			DNAAttributes: linuxDNA,
		}
	}
	return seededFleetQuery(data...)
}

// fleetWithTenantStewards builds a fleet.FleetQuery from stewardID → tenantID pairs.
func fleetWithTenantStewards(pairs map[string]string) fleet.FleetQuery {
	data := make([]fleet.StewardData, 0, len(pairs))
	for id, tenant := range pairs {
		data = append(data, fleet.StewardData{
			ID:       id,
			TenantID: tenant,
			Status:   "online",

			DNAAttributes: linuxDNA,
		})
	}
	return seededFleetQuery(data...)
}

// makeOsqueryRequestForTenant is makeOsqueryRequest with an authenticated caller
// tenant in the request context — the value the auth middleware installs under
// ctxkeys.TenantID for API-key, session, and JWT principals.
func makeOsqueryRequestForTenant(t *testing.T, s *Server, body interface{}, principal *Principal, tenantID string) *http.Request {
	t.Helper()
	req := makeOsqueryRequest(t, s, body, principal)
	if tenantID != "" {
		req = req.WithContext(withCallerTenant(req.Context(), tenantID))
	}
	return req
}

// dispatchedStewardIDs returns the set of steward IDs the stub dispatcher saw.
func dispatchedStewardIDs(d *stubOsqueryDispatcher) map[string]bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	ids := make(map[string]bool, len(d.calls))
	for _, c := range d.calls {
		ids[c.stewardID] = true
	}
	return ids
}

// ---- Tests: tenant isolation ------------------------------------------------

// TestHandleOsqueryQuery_CrossTenantSelectorRejected verifies that a tenant-scoped
// caller cannot target another tenant's subtree by putting a foreign tenant prefix
// in the selector. Without the authz check, selector.Parse discards the parsed
// tenant path and fleet.Filter{TenantSubtree: ""} fans the query out fleet-wide,
// leaking process lists and steward IDs across tenants.
func TestHandleOsqueryQuery_CrossTenantSelectorRejected(t *testing.T) {
	server := setupTestServer(t)
	seedTenantTree(t, server)
	disp := &stubOsqueryDispatcher{}
	server.SetOsqueryDispatcher(disp)
	server.fleetQuery = fleetWithTenantStewards(map[string]string{
		"steward-a": "msp-a",
		"steward-b": "msp-b",
	})

	body := osqueryQueryRequest{CatalogID: "host_info", Selector: "msp-b/all"}
	req := makeOsqueryRequestForTenant(t, server, body, osqueryStrongPrincipal(), "msp-a")
	rec := httptest.NewRecorder()

	server.handleOsqueryQuery(rec, req)

	require.Equal(t, http.StatusForbidden, rec.Code,
		"a selector naming another tenant's subtree must be rejected with 403")

	var errResp ErrorResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&errResp))
	require.NotNil(t, errResp.Error)
	assert.Equal(t, "CROSS_TENANT", errResp.Error.Code,
		"cross-tenant rejection must carry the CROSS_TENANT code")

	assert.Empty(t, disp.calls,
		"no steward may be dispatched to when the tenant boundary is violated")
}

// TestHandleOsqueryQuery_TenantScopedCallerLimitedToOwnSubtree verifies that a
// tenant-scoped caller sending the unqualified "all" selector reaches only its own
// tenant and descendants — never a sibling tenant's stewards.
func TestHandleOsqueryQuery_TenantScopedCallerLimitedToOwnSubtree(t *testing.T) {
	server := setupTestServer(t)
	seedTenantTree(t, server)
	disp := &stubOsqueryDispatcher{}
	server.SetOsqueryDispatcher(disp)
	server.fleetQuery = fleetWithTenantStewards(map[string]string{
		"steward-a":       "msp-a",
		"steward-a-child": "client-1",
		"steward-b":       "msp-b",
		"steward-root":    "root",
	})

	body := osqueryQueryRequest{CatalogID: "host_info", Selector: "all"}
	req := makeOsqueryRequestForTenant(t, server, body, osqueryStrongPrincipal(), "msp-a")
	rec := httptest.NewRecorder()

	handler := server.requirePermission("osquery", "execute")(http.HandlerFunc(server.handleOsqueryQuery))
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	ids := dispatchedStewardIDs(disp)
	assert.True(t, ids["steward-a"], "caller's own tenant must be targeted")
	assert.True(t, ids["steward-a-child"], "descendant tenant steward must be targeted via the resolved subtree set")
	assert.False(t, ids["steward-b"], "sibling tenant steward must not be targeted")
	assert.False(t, ids["steward-root"], "parent tenant steward must not be targeted")
	assert.Len(t, ids, 2, "only the caller's own tenant and its descendants may be dispatched to")
}

// TestHandleOsqueryQuery_TenantPrefixWithinSubtreeAllowed verifies that a selector
// prefix naming a descendant of the caller's tenant narrows the dispatch instead of
// being rejected.
func TestHandleOsqueryQuery_TenantPrefixWithinSubtreeAllowed(t *testing.T) {
	server := setupTestServer(t)
	seedTenantTree(t, server)
	disp := &stubOsqueryDispatcher{}
	server.SetOsqueryDispatcher(disp)
	server.fleetQuery = fleetWithTenantStewards(map[string]string{
		"steward-a":       "msp-a",
		"steward-a-child": "client-1",
		"steward-b":       "msp-b",
	})

	body := osqueryQueryRequest{CatalogID: "host_info", Selector: "client-1/all"}
	req := makeOsqueryRequestForTenant(t, server, body, osqueryStrongPrincipal(), "msp-a")
	rec := httptest.NewRecorder()

	handler := server.requirePermission("osquery", "execute")(http.HandlerFunc(server.handleOsqueryQuery))
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	ids := dispatchedStewardIDs(disp)
	assert.True(t, ids["steward-a-child"], "the named descendant tenant must be targeted")
	assert.Len(t, ids, 1, "a descendant prefix must narrow the dispatch to that subtree only")
}

// TestHandleOsqueryQuery_AdminCallerUnrestricted verifies that an admin caller
// (no tenant in context — e.g. an mTLS cert admin) still reaches the whole fleet,
// so the tenant check does not regress the admin path.
func TestHandleOsqueryQuery_AdminCallerUnrestricted(t *testing.T) {
	server := setupTestServer(t)
	disp := &stubOsqueryDispatcher{}
	server.SetOsqueryDispatcher(disp)
	server.fleetQuery = fleetWithTenantStewards(map[string]string{
		"steward-a": "msp-a",
		"steward-b": "msp-b",
	})

	body := osqueryQueryRequest{CatalogID: "host_info", Selector: "all"}
	req := makeOsqueryRequest(t, server, body, osqueryStrongPrincipal()) // no ctxkeys.TenantID
	rec := httptest.NewRecorder()

	handler := server.requirePermission("osquery", "execute")(http.HandlerFunc(server.handleOsqueryQuery))
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	ids := dispatchedStewardIDs(disp)
	assert.Len(t, ids, 2, "an admin caller with no tenant scope reaches the whole fleet")
}

// ---- Tests: REQUIRED TEST — any-node service --------------------------------

// TestHandleOsqueryQuery_SucceedsOnNonAuthoritativeNode is the [REQUIRED TEST] for
// this file (Issue #3761, ADR-031 Decision 1): handleOsqueryQuery used to return 503
// without dispatching when the serving node held no lease-backed leadership. Any-node
// service means every cluster node answers the query — an osquery fan-out reads live
// steward state over the data plane and mutates no controller state, so leadership is
// irrelevant to it. Against a real, deliberately non-authoritative *ha.Manager
// (ClusterMode, no lease ever acquired) the query must dispatch and return its rows.
func TestHandleOsqueryQuery_SucceedsOnNonAuthoritativeNode(t *testing.T) {
	disp := &stubOsqueryDispatcher{
		rows: []map[string]string{
			{"hostname": "host-a"},
		},
	}
	server := setupTestServer(t)
	server.SetOsqueryDispatcher(disp)
	server.fleetQuery = fleetWithStewardIDs("steward-1")
	server.haManager = newNonAuthoritativeHAManager(t)

	body := osqueryQueryRequest{CatalogID: "host_info", Selector: "all"}
	req := makeOsqueryRequest(t, server, body, osqueryStrongPrincipal())
	rec := httptest.NewRecorder()

	handler := server.requirePermission("osquery", "execute")(http.HandlerFunc(server.handleOsqueryQuery))
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code,
		"a non-authoritative node must still answer the query: %s", rec.Body.String())
	assert.Len(t, disp.calls, 1, "the dispatcher must be called once for the single target steward")
}

// ---- Tests: REQUIRED TEST — assurance gate ----------------------------------

// TestHandleOsqueryQuery_APIKeyRejected verifies that an API-key principal
// (Machine assurance) is rejected because osquery:execute requires AssuranceStrong.
// This is the REQUIRED TEST for the assurance AC (Issue #3569).
func TestHandleOsqueryQuery_APIKeyRejected(t *testing.T) {
	server := setupTestServer(t)
	server.SetOsqueryDispatcher(&stubOsqueryDispatcher{})
	server.fleetQuery = fleetWithStewardIDs("steward-1")

	// An API key has Machine assurance — cannot satisfy AssuranceStrong.
	apiKey := NewTestKey(t, server, []string{"osquery:execute"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/osquery/query",
		bytes.NewBufferString(`{"catalog_id":"host_info","selector":"all"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", apiKey)
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code,
		"API-key principal must be rejected with 403 (AssuranceStrong gate)")
	assert.Empty(t, rec.Header().Get("WWW-Authenticate"),
		"Machine-assurance 403 must not include a step-up challenge")
}

// TestHandleOsqueryQuery_NoPresenceToken verifies that a Strong-assurance principal
// without a presence token is rejected because osquery:execute has RequireUserPresence.
// This is the REQUIRED TEST for the presence AC (Issue #3569).
func TestHandleOsqueryQuery_NoPresenceToken(t *testing.T) {
	server := setupTestServer(t)
	server.SetOsqueryDispatcher(&stubOsqueryDispatcher{})
	server.fleetQuery = fleetWithStewardIDs("steward-1")

	body := osqueryQueryRequest{CatalogID: "host_info", Selector: "all"}
	bodyBytes, err := json.Marshal(body)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/osquery/query", bytes.NewReader(bodyBytes))
	req.Header.Set("Content-Type", "application/json")
	// Inject a strong principal but NO presence token.
	req = req.WithContext(context.WithValue(req.Context(), principalContextKey, osqueryStrongPrincipal()))
	// Deliberately omit presenceTokenHeader.

	rec := httptest.NewRecorder()
	handler := server.requirePermission("osquery", "execute")(http.HandlerFunc(server.handleOsqueryQuery))
	handler.ServeHTTP(rec, req)

	// Missing presence token must return 401 with step-up challenge.
	assert.Equal(t, http.StatusUnauthorized, rec.Code,
		"missing presence token must return 401 (RequireUserPresence gate)")
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), "presence",
		"response must include step-up challenge when presence token is absent")
}

// ---- Tests: fan-out and partial results -------------------------------------

// TestHandleOsqueryQuery_FanOutSuccess verifies that a successful dispatch to
// multiple stewards returns per-steward rows in the response.
func TestHandleOsqueryQuery_FanOutSuccess(t *testing.T) {
	rows := []map[string]string{
		{"hostname": "host-a"},
	}
	disp := &stubOsqueryDispatcher{rows: rows}
	server := setupTestServer(t)
	server.SetOsqueryDispatcher(disp)
	server.fleetQuery = fleetWithStewardIDs("steward-1", "steward-2")

	body := osqueryQueryRequest{
		CatalogID: "host_info",
		Selector:  "all",
	}
	req := makeOsqueryRequest(t, server, body, osqueryStrongPrincipal())
	rec := httptest.NewRecorder()

	handler := server.requirePermission("osquery", "execute")(http.HandlerFunc(server.handleOsqueryQuery))
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	raw, err := json.Marshal(resp.Data)
	require.NoError(t, err)
	var qResp osqueryQueryResponse
	require.NoError(t, json.Unmarshal(raw, &qResp))

	require.Len(t, qResp.Results, 2, "must return one result per targeted steward")
	for _, res := range qResp.Results {
		assert.Empty(t, res.Error, "successful dispatch must not set error")
		assert.Equal(t, osqueryTable{columns: []string{"hostname"}, rows: [][]string{{"host-a"}}}, res.Rows)
	}

	// Both stewards must have been dispatched to (fan-out, not short-circuit).
	ids := make(map[string]bool)
	for _, c := range disp.calls {
		ids[c.stewardID] = true
	}
	assert.True(t, ids["steward-1"], "steward-1 must be dispatched to")
	assert.True(t, ids["steward-2"], "steward-2 must be dispatched to")
}

// TestHandleOsqueryQuery_PartialFailure verifies that when one steward fails the
// response still includes a result entry for it with an error field, while the
// other steward's rows are returned normally (partial success, AC "per-steward error
// status on individual failures").
func TestHandleOsqueryQuery_PartialFailure(t *testing.T) {
	partialDisp := &partialOsqueryDispatcher{
		failSteward: "steward-2",
		failErr:     errors.New("steward not connected to osquery stream"),
		rows:        []map[string]string{{"hostname": "host-1"}},
	}
	server := setupTestServer(t)
	server.SetOsqueryDispatcher(partialDisp)
	server.fleetQuery = fleetWithStewardIDs("steward-1", "steward-2")

	body := osqueryQueryRequest{CatalogID: "host_info", Selector: "all"}
	req := makeOsqueryRequest(t, server, body, osqueryStrongPrincipal())
	rec := httptest.NewRecorder()

	handler := server.requirePermission("osquery", "execute")(http.HandlerFunc(server.handleOsqueryQuery))
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code,
		"partial failure must return 200 — per-steward error status is in the body")

	var resp APIResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	raw, err := json.Marshal(resp.Data)
	require.NoError(t, err)
	var qResp osqueryQueryResponse
	require.NoError(t, json.Unmarshal(raw, &qResp))

	require.Len(t, qResp.Results, 2)

	resultsByID := make(map[string]osqueryStewardResult)
	for _, r := range qResp.Results {
		resultsByID[r.StewardID] = r
	}

	s1 := resultsByID["steward-1"]
	assert.Empty(t, s1.Error, "steward-1 result must not carry an error")
	assert.Equal(t, osqueryTable{columns: []string{"hostname"}, rows: [][]string{{"host-1"}}}, s1.Rows, "steward-1 must return the expected row")

	s2 := resultsByID["steward-2"]
	assert.NotEmpty(t, s2.Error, "steward-2 result must carry a per-steward error")
	assert.Empty(t, s2.Rows, "steward-2 result must have no rows on failure")
}

// ---- Tests: validation ------------------------------------------------------

// TestHandleOsqueryQuery_EmptySelector verifies that an empty selector returns 400.
func TestHandleOsqueryQuery_EmptySelector(t *testing.T) {
	server := setupTestServer(t)
	server.SetOsqueryDispatcher(&stubOsqueryDispatcher{})

	body := osqueryQueryRequest{CatalogID: "host_info", Selector: ""}
	req := makeOsqueryRequest(t, server, body, osqueryStrongPrincipal())
	rec := httptest.NewRecorder()

	server.handleOsqueryQuery(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestHandleOsqueryQuery_EmptyCatalogID verifies that a missing catalog_id returns 400.
func TestHandleOsqueryQuery_EmptyCatalogID(t *testing.T) {
	server := setupTestServer(t)
	server.SetOsqueryDispatcher(&stubOsqueryDispatcher{})

	body := osqueryQueryRequest{CatalogID: "", Selector: "all"}
	req := makeOsqueryRequest(t, server, body, osqueryStrongPrincipal())
	rec := httptest.NewRecorder()

	server.handleOsqueryQuery(rec, req)

	assert.Equal(t, http.StatusBadRequest, rec.Code)
}

// TestHandleOsqueryQuery_NilDispatcherReturns503 verifies that a nil dispatcher returns 503.
func TestHandleOsqueryQuery_NilDispatcherReturns503(t *testing.T) {
	server := setupTestServer(t)
	// osqueryDispatcher is nil by default (no SetOsqueryDispatcher call).

	body := osqueryQueryRequest{CatalogID: "host_info", Selector: "all"}
	req := makeOsqueryRequest(t, server, body, osqueryStrongPrincipal())
	rec := httptest.NewRecorder()

	server.handleOsqueryQuery(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// TestHandleOsqueryQuery_NoTargets verifies that a selector matching zero stewards
// returns an empty results list with 200.
func TestHandleOsqueryQuery_NoTargets(t *testing.T) {
	server := setupTestServer(t)
	server.SetOsqueryDispatcher(&stubOsqueryDispatcher{})
	server.fleetQuery = fleetWithStewardIDs() // empty fleet

	body := osqueryQueryRequest{CatalogID: "host_info", Selector: "all"}
	req := makeOsqueryRequest(t, server, body, osqueryStrongPrincipal())
	rec := httptest.NewRecorder()

	handler := server.requirePermission("osquery", "execute")(http.HandlerFunc(server.handleOsqueryQuery))
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)

	var resp APIResponse
	require.NoError(t, json.NewDecoder(rec.Body).Decode(&resp))
	raw, err := json.Marshal(resp.Data)
	require.NoError(t, err)
	var qResp osqueryQueryResponse
	require.NoError(t, json.Unmarshal(raw, &qResp))

	assert.Empty(t, qResp.Results, "zero-target selector must return empty results, not an error")
}

// TestHandleOsqueryQuery_SendsCheckedQuery verifies that a steward gets the SQL of
// the catalog entry with the validated params in it.
func TestHandleOsqueryQuery_SendsCheckedQuery(t *testing.T) {
	disp := &stubOsqueryDispatcher{}
	server := setupTestServer(t)
	server.SetOsqueryDispatcher(disp)
	server.fleetQuery = fleetWithStewardIDs("steward-1")

	rec := postOsqueryQuery(t, server, osqueryQueryRequest{
		CatalogID: "listening_ports",
		Params:    map[string]string{"protocol_num": "17"},
		Selector:  "all",
	})

	require.Equal(t, http.StatusOK, rec.Code)
	require.Len(t, disp.calls, 1)
	assert.Contains(t, disp.calls[0].query.SQL(), "WHERE protocol = 17 ")
	assert.Equal(t, []string{"listening_ports"}, disp.calls[0].query.Tables())
}

// TestHandleOsqueryQuery_AuditEmitted verifies that a successful dispatch results
// in an audit event being emitted, recording the steward target, the catalog
// query ID, and the caller identity.
func TestHandleOsqueryQuery_AuditEmitted(t *testing.T) {
	rows := []map[string]string{
		{"hostname": "host-audit"},
	}
	server := setupTestServer(t)
	server.SetOsqueryDispatcher(&stubOsqueryDispatcher{rows: rows})
	server.fleetQuery = fleetWithStewardIDs("steward-audit")

	body := osqueryQueryRequest{CatalogID: "host_info", Selector: "all"}
	req := makeOsqueryRequest(t, server, body, osqueryStrongPrincipal())
	rec := httptest.NewRecorder()

	handler := server.requirePermission("osquery", "execute")(http.HandlerFunc(server.handleOsqueryQuery))
	handler.ServeHTTP(rec, req)

	require.Equal(t, http.StatusOK, rec.Code,
		"audit emission must not prevent a 200 response")

	require.NoError(t, server.auditManager.Flush(context.Background()),
		"flush so the audit event reaches the store before it is queried")

	auditRec := getAuditEntries(server, "root", "")
	require.Equal(t, http.StatusOK, auditRec.Code)

	var resp auditResp
	require.NoError(t, json.NewDecoder(auditRec.Body).Decode(&resp))
	require.NotEmpty(t, resp.Data.Entries, "expected an audit entry for the osquery dispatch")

	entry := resp.Data.Entries[0]
	assert.Equal(t, "osquery.query.dispatch", entry.Action)
	assert.Equal(t, "cert-admin", entry.UserID, "caller identity must be recorded")
	assert.Equal(t, "host_info", entry.Details["catalog_id"], "catalog query ID must be recorded")
	assert.Equal(t, "steward-audit", entry.Details["steward_0"], "steward target must be recorded")
}

// endRequestOsqueryDispatcher ends the request (cancels its context) while the
// fan-out is in progress, the way a client disconnect does, then answers.
type endRequestOsqueryDispatcher struct {
	endRequest context.CancelFunc
}

func (d *endRequestOsqueryDispatcher) QuerySteward(context.Context, string, *osquerymodule.CheckedQuery, *stewardosquery.Openings, *stewardosquery.Budget) (*stewardosquery.Answer, error) {
	d.endRequest()
	return answerWith([]map[string]string{{"hostname": "h"}}), nil
}

// TestHandleOsqueryQuery_AuditRecordedWhenRequestEndsDuringFanOut verifies that
// a dispatched query always has its osquery.query.dispatch record, also when the
// client has gone away before the fan-out finishes. Before the audit write used
// a context detached from the request, the enqueue raced the already-cancelled
// request context and abandoned roughly half of the records, so each round
// below fails on that code with probability 1/2 and the loop makes a pass by
// luck practically impossible.
func TestHandleOsqueryQuery_AuditRecordedWhenRequestEndsDuringFanOut(t *testing.T) {
	const rounds = 64
	server := setupTestServer(t)
	server.fleetQuery = fleetWithStewardIDs("steward-a", "steward-b")
	principal := osqueryStrongPrincipal()
	body := osqueryQueryRequest{CatalogID: "host_info", Selector: "all"}

	for i := 0; i < rounds; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		server.SetOsqueryDispatcher(&endRequestOsqueryDispatcher{endRequest: cancel})

		req := makeOsqueryRequest(t, server, body, principal)
		req = req.WithContext(context.WithValue(ctx, principalContextKey, principal))
		req = req.WithContext(withCallerTenant(req.Context(), principal.TenantID))
		rec := httptest.NewRecorder()
		server.requirePermission("osquery", "execute")(http.HandlerFunc(server.handleOsqueryQuery)).ServeHTTP(rec, req)
		cancel()
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Error(t, ctx.Err(), "the request must have ended during the fan-out")

		entries := auditEntriesByAction(t, server, "osquery.query.dispatch")
		require.Len(t, entries, i+1, "round %d: every dispatched query must have exactly one audit record", i)
		last := entries[len(entries)-1]
		for _, e := range entries {
			if e.Timestamp.After(last.Timestamp) {
				last = e
			}
		}
		assert.Equal(t, principal.ID, last.UserID, "the record must name the acting principal")
		assert.Equal(t, "host_info", last.Details["catalog_id"])
		assert.Equal(t, "2", last.Details["target_count"])
	}
}

// TestHandleOsqueryQuery_RefusedRequestWritesNoDispatchRecord verifies that
// requests refused before dispatch (validation, unknown catalog entry, missing
// selector) write no osquery.query.dispatch record.
func TestHandleOsqueryQuery_RefusedRequestWritesNoDispatchRecord(t *testing.T) {
	server := setupTestServer(t)
	disp := &stubOsqueryDispatcher{}
	server.SetOsqueryDispatcher(disp)
	server.fleetQuery = fleetWithStewardIDs("steward-1")

	for name, body := range map[string]osqueryQueryRequest{
		"missing catalog id": {Selector: "all"},
		"unknown catalog id": {CatalogID: "no_such_entry", Selector: "all"},
		"missing selector":   {CatalogID: "host_info"},
	} {
		t.Run(name, func(t *testing.T) {
			req := makeOsqueryRequest(t, server, body, osqueryStrongPrincipal())
			rec := httptest.NewRecorder()
			server.requirePermission("osquery", "execute")(http.HandlerFunc(server.handleOsqueryQuery)).ServeHTTP(rec, req)
			assert.Equal(t, http.StatusBadRequest, rec.Code)
			assert.Empty(t, dispatchedStewardIDs(disp))
			assert.Empty(t, auditEntriesByAction(t, server, "osquery.query.dispatch"))
		})
	}
}

// TestHandleOsqueryQuery_LeavesOutRetiredStewards: a query is neither counted for nor
// sent to a deregistered or revoked steward.
func TestHandleOsqueryQuery_LeavesOutRetiredStewards(t *testing.T) {
	server := setupTestServer(t)
	active, lost, deregistered, revoked := seedOneStewardPerReach(t, server, "msp-a")

	query := func(t *testing.T, sel string) (osqueryQueryResponse, map[string]bool) {
		t.Helper()
		disp := &stubOsqueryDispatcher{}
		server.SetOsqueryDispatcher(disp)
		body := osqueryQueryRequest{CatalogID: "host_info", Selector: sel}
		rec := httptest.NewRecorder()
		server.handleOsqueryQuery(rec, makeOsqueryRequestForTenant(t, server, body, osqueryStrongPrincipal(), "msp-a"))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp struct {
			Data osqueryQueryResponse `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		return resp.Data, dispatchedStewardIDs(disp)
	}

	got, dispatched := query(t, "all")
	assert.Equal(t, 2, got.Summary.Matched)
	answered := make([]string, 0, len(got.Results))
	for _, res := range got.Results {
		answered = append(answered, res.StewardID)
	}
	assert.ElementsMatch(t, []string{active, lost}, answered)
	assert.Equal(t, map[string]bool{active: true, lost: true}, dispatched)

	for _, id := range []string{deregistered, revoked} {
		got, dispatched := query(t, "id:"+id)
		assert.Zero(t, got.Summary.Matched)
		assert.Empty(t, got.Results)
		assert.Empty(t, dispatched)
	}
}
