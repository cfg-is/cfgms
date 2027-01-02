// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardosquery "github.com/cfgis/cfgms/features/controller/osquery"
	osquerymodule "github.com/cfgis/cfgms/features/modules/extended/osquery"
	"github.com/cfgis/cfgms/pkg/session"
)

// ---- Test doubles -----------------------------------------------------------

// stubOsqueryDispatcher is a real (non-mock) dispatcher that carries a fixed
// response. It records calls for assertion without expectations (not a mock).
// A question asks its stewards concurrently, so calls is guarded by mu.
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

// osqueryStrongPrincipal returns a Strong-assurance principal for testing the
// AssuranceStrong gate of osquery:execute.
func osqueryStrongPrincipal() *Principal {
	return &Principal{
		ID:            "cert-admin",
		Name:          "mtls-cert:cert-admin",
		Assurance:     session.AssuranceStrong,
		CertSerial:    "test-serial",
		ImplicitAdmin: true,
	}
}

// linuxDNA is the operating system of the stewards in the test fleets. A query is
// checked for the platform of its steward, so a steward without one gets none.
var linuxDNA = map[string]string{"os": "linux"}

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

// uptimeOfAll asks the uptime of every device that the person reaches.
func uptimeOfAll() fleetQueryRequest {
	return fleetQueryRequest{Kind: "uptime", Selector: "all"}
}

// ---- Tests: the route -------------------------------------------------------

// The routes of the query catalog do not exist: a caller who is signed in gets the
// answer of an unknown route.
func TestRemovedOsqueryRoutesAnswer404(t *testing.T) {
	server, person := fqServer(t)
	unknown := routeCall(t, server, person, http.MethodGet, "/api/v1/no-such-route", nil, "")
	require.Equal(t, http.StatusNotFound, unknown.Code)
	unknownBody := unknown.Body.String()
	for _, route := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/osquery/query"},
		{http.MethodGet, "/api/v1/osquery/catalog"},
	} {
		rec := routeCall(t, server, person, route.method, route.path, nil, "")
		assert.Equal(t, http.StatusNotFound, rec.Code, "%s %s: %s", route.method, route.path, rec.Body.String())
		assert.JSONEq(t, withoutTimestamp(t, unknownBody), withoutTimestamp(t, rec.Body.String()), route.path)

		req := httptest.NewRequest(route.method, route.path, strings.NewReader("{}"))
		req.Header.Set("X-API-Key", NewTestKey(t, server, []string{"osquery:execute", "osquery:list-catalog"}))
		keyed := httptest.NewRecorder()
		server.router.ServeHTTP(keyed, req)
		assert.Equal(t, http.StatusNotFound, keyed.Code, "%s %s with an API key", route.method, route.path)
	}
}

// A question reads live steward state and changes no controller state, so every cluster
// node answers it, also one that holds no leadership (Issue #3761, ADR-031 Decision 1).
func TestFleetQuery_SucceedsOnNonAuthoritativeNode(t *testing.T) {
	server, person := fqServer(t, fqDevice("steward-1", asMSPA, "linux"))
	disp := &stubOsqueryDispatcher{rows: []map[string]string{{"days": "1"}}}
	server.SetOsqueryDispatcher(disp)
	server.haManager = newNonAuthoritativeHAManager(t)

	got := answered(t, postFleetQuery(t, server, person, uptimeOfAll()))
	assert.Equal(t, map[string]string{"steward-1": "answered"}, got.outcomes())
	assert.Len(t, disp.calls, 1)
}

// An API key has Machine assurance, which does not satisfy osquery:execute.
func TestFleetQuery_APIKeyRejectedAtTheRoute(t *testing.T) {
	server, _ := fqServer(t, fqDevice("steward-1", asMSPA, "linux"))
	raw, err := json.Marshal(uptimeOfAll())
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/query", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-API-Key", NewTestKey(t, server, []string{"osquery:execute"}))
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "INSUFFICIENT_PERMISSIONS")
	assert.Empty(t, rec.Header().Get("WWW-Authenticate"), "a key cannot step up")
	assert.Empty(t, auditEntriesByAction(t, server, fleetQuestionAction))
}

// A strong session asks a question and a raw query with no X-Presence-Token.
func TestFleetQuery_StrongSessionIsAnsweredWithoutATap(t *testing.T) {
	server, _ := rawServer(t, "fq-no-tap", []string{"uptime"}, fqDevice("steward-1", asMSPA, "linux"))
	askingKinds(t, server, asMSPA, "fq-no-tap-kinds", 200, "uptime")
	person := fqPerson(t, server, "fq-no-tap-both", asMSPA, "role-fq-no-tap", "fq-no-tap-kinds")
	server.SetOsqueryDispatcher(&stubOsqueryDispatcher{rows: []map[string]string{{"days": "1", "hours": "2"}}})

	for _, q := range []struct {
		path string
		body any
	}{
		{"/api/v1/query", uptimeOfAll()},
		{"/api/v1/query/raw", rawBySelector(rawUptime)},
	} {
		got := answered(t, routeCall(t, server, person, http.MethodPost, q.path, q.body, ""))
		assert.Equal(t, map[string]string{"steward-1": "answered"}, got.outcomes(), q.path)
	}
}

// A session below strong gets the step-up challenge for sign-in strength only.
func TestFleetQuery_BelowStrongGetsStepUpWithoutPresence(t *testing.T) {
	server, person := fqServer(t, fqDevice("steward-1", asMSPA, "linux"))
	person.Assurance, person.CertSerial = session.AssuranceBasic, ""

	for _, path := range []string{"/api/v1/query", "/api/v1/query/raw"} {
		rec := routeCall(t, server, person, http.MethodPost, path, uptimeOfAll(), "")
		require.Equal(t, http.StatusUnauthorized, rec.Code, "%s: %s", path, rec.Body.String())
		assert.Equal(t, `CFGMS-StepUp realm="cfgms", required="strong"`, rec.Header().Get("WWW-Authenticate"), path)
	}
	assert.Empty(t, auditEntriesByAction(t, server, fleetQuestionAction))
}

func TestFleetQuery_NoDispatcherReturns503(t *testing.T) {
	server, person := fqServer(t, fqDevice("steward-1", asMSPA, "linux"))
	server.SetOsqueryDispatcher(nil)
	refusedWith(t, postFleetQuery(t, server, person, uptimeOfAll()), http.StatusServiceUnavailable, "SERVICE_UNAVAILABLE")
	assert.Zero(t, server.osqueryQuestions.Load())
}

// A question is neither counted for nor sent to a deregistered or revoked steward.
func TestFleetQuery_LeavesOutRetiredStewards(t *testing.T) {
	server, person := fqServer(t)
	useServerFleetQuery(server)
	active, lost, deregistered, revoked := seedOneStewardPerReach(t, server, asMSPA)

	ask := func(body fleetQueryRequest) (fqAnswer, map[string]bool) {
		t.Helper()
		disp := &stubOsqueryDispatcher{}
		server.SetOsqueryDispatcher(disp)
		return answered(t, postFleetQuery(t, server, person, body)), dispatchedStewardIDs(disp)
	}

	got, dispatched := ask(uptimeOfAll())
	assert.ElementsMatch(t, []string{active, lost}, got.ids())
	assert.Equal(t, map[string]bool{active: true, lost: true}, dispatched)

	for _, id := range []string{deregistered, revoked} {
		got, dispatched := ask(fleetQueryRequest{Kind: "uptime", Selector: "id:" + id})
		assert.Empty(t, got.Devices)
		assert.Empty(t, dispatched)

		got, dispatched = ask(byIDs("uptime", []string{id}))
		assert.Empty(t, got.Devices)
		assert.Equal(t, 1, got.Summary.UnknownIDs)
		assert.Empty(t, dispatched)
	}
}
