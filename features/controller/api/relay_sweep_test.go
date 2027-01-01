// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The exact-tenant sweep calls every GET route of the real router as one caller and
// records which routes answered 200 and which leaked a value of another tenant.

// sweepGetter performs one GET as the caller under test. batch names the call
// group, so a caller can spread calls over auth-defense buckets.
type sweepGetter func(t *testing.T, batch int, path string) relayResult

type sweepCaller struct {
	tenant    string   // the caller's own tenant
	steward   string   // a steward of the caller's own tenant
	forbidden []string // values of other tenants that must never appear
	get       sweepGetter
	// namedOthers are tenants the query-string variants name.
	namedOthers []string
}

type sweepOutcome struct {
	ok          map[string]bool     // route template -> answered 200 (no query string)
	leaks       map[string][]string // request -> leaked values
	namedServed []string            // query naming another tenant answered 200
}

var sweepPathVar = regexp.MustCompile(`\{([^}:]+)(:[^}]*)?\}`)

// sweepFill returns the value for a template's single path variable when it names
// a tenant or a steward: the caller's own tenant or steward.
func (c sweepCaller) sweepFill(tpl, name string) (string, bool) {
	switch {
	case name == "tenant_id" || name == "tenant_path" || (name == "id" && strings.HasPrefix(tpl, "/api/v1/tenants/{id")):
		return c.tenant, true
	case name == "steward_id" || name == "device_id" || (name == "id" && strings.HasPrefix(tpl, "/api/v1/stewards/{id")):
		return c.steward, true
	}
	return "", false
}

// sweepRequests lists every GET route of the main router under /api/v1/ with no
// path variable, or with one that names a tenant or steward, as template -> path.
func (c sweepCaller) sweepRequests(t *testing.T, srv *Server) map[string]string {
	t.Helper()
	out := map[string]string{}
	require.NoError(t, srv.router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		if route.GetHandler() == nil {
			return nil
		}
		tpl, err := route.GetPathTemplate()
		methods, merr := route.GetMethods()
		if err != nil || merr != nil || !strings.HasPrefix(tpl, "/api/v1/") || !containsString(methods, http.MethodGet) {
			return nil
		}
		vars := sweepPathVar.FindAllStringSubmatch(tpl, -1)
		switch len(vars) {
		case 0:
			out[tpl] = tpl
		case 1:
			if v, ok := c.sweepFill(tpl, vars[0][1]); ok {
				out[tpl] = strings.Replace(tpl, vars[0][0], v, 1)
			}
		}
		return nil
	}))
	require.Greater(t, len(out), 60, "the sweep must walk the whole router")
	return out
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func (c sweepCaller) sweep(t *testing.T, srv *Server) sweepOutcome {
	t.Helper()
	out := sweepOutcome{ok: map[string]bool{}, leaks: map[string][]string{}}
	reqs := c.sweepRequests(t, srv)
	tpls := make([]string, 0, len(reqs))
	for tpl := range reqs {
		tpls = append(tpls, tpl)
	}
	sort.Strings(tpls)
	for batch, tpl := range tpls {
		queries := []string{""}
		if reqs[tpl] == tpl {
			for _, other := range c.namedOthers {
				queries = append(queries, "?tenant="+other, "?tenant_id="+other)
			}
		}
		for _, q := range queries {
			res := c.get(t, batch, reqs[tpl]+q)
			if q == "" && res.status == http.StatusOK {
				out.ok[tpl] = true
			}
			if q != "" && res.status == http.StatusOK {
				out.namedServed = append(out.namedServed, tpl+q)
			}
			for _, v := range c.forbidden {
				if v != "" && strings.Contains(string(res.body), v) {
					out.leaks[tpl+q] = append(out.leaks[tpl+q], v)
				}
			}
		}
	}
	return out
}

// relaySweepCaller is a relay principal of tenantID holding every run-grantable
// permission, with one device (and grant) per batch so the sweep's refusals do not
// exhaust one device's auth-defense bucket.
func (e *relayScopeEnv) relaySweepCaller(t *testing.T, tenantID string, forbidden, namedOthers []string) sweepCaller {
	perms := relayRunGrantableKnownPermissions(t, e.srv, tenantID)
	granted := map[int]bool{}
	return sweepCaller{
		tenant: tenantID, steward: e.stewards[tenantID], forbidden: forbidden, namedOthers: namedOthers,
		get: func(t *testing.T, batch int, path string) relayResult {
			device := fmt.Sprintf("dev-%s-%d", tenantID, batch)
			if !granted[batch] {
				e.grant(t, device, tenantID, "exec-"+device, perms)
				granted[batch] = true
			}
			return e.call(t, device, "exec-"+device, http.MethodGet, path, "")
		},
	}
}

// apiKeySweepCaller is an API key of tenantID minted the normal way with the same
// permissions a run could get, calling the router directly from one source address
// per batch.
func (e *relayScopeEnv) apiKeySweepCaller(t *testing.T, tenantID string, forbidden []string) sweepCaller {
	key := NewEphemeralTestKey(t, e.srv, relayRunGrantableKnownPermissions(t, e.srv, tenantID), tenantID, time.Hour)
	return sweepCaller{
		tenant: tenantID, steward: e.stewards[tenantID], forbidden: forbidden,
		get: func(t *testing.T, batch int, path string) relayResult {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set("X-API-Key", key)
			req.RemoteAddr = fmt.Sprintf("10.%d.%d.1:4000", batch/250, batch%250)
			rec := httptest.NewRecorder()
			e.srv.GetRouter().ServeHTTP(rec, req)
			return relayResult{status: rec.Code, body: rec.Body.Bytes()}
		},
	}
}

// relaySweepRequired200MSP and relaySweepRequired200Root pin the routes that must
// answer 200 to the locked relay principal: a route that silently stops being
// exercised fails the sweep instead of passing it vacuously. A by-id route is filled
// with the caller's own tenant or steward.
var relaySweepRequired200MSP = []string{
	"/api/v1/accounts", "/api/v1/api-keys", "/api/v1/audit/entries", "/api/v1/clusters",
	"/api/v1/configs", "/api/v1/credential-requests", "/api/v1/enrolment-tokens", "/api/v1/fleet/health",
	"/api/v1/monitoring/anomalies", "/api/v1/monitoring/config", "/api/v1/monitoring/health",
	"/api/v1/osquery/catalog", "/api/v1/rbac/permissions", "/api/v1/rbac/roles",
	"/api/v1/reports/compliance/status", "/api/v1/reports/dashboard/alerts", "/api/v1/reports/dashboard/overview",
	"/api/v1/reports/dashboard/trends", "/api/v1/reports/drift/summary", "/api/v1/reports/templates",
	"/api/v1/stewards", "/api/v1/stewards/connections/all", "/api/v1/stewards/{id}", "/api/v1/stewards/{id}/config/effective",
	"/api/v1/stewards/{id}/dna", "/api/v1/stewards/{id}/logs", "/api/v1/stewards/{id}/modules",
	"/api/v1/stewards/{id}/reboot-window",
	"/api/v1/tenants", "/api/v1/tenants/{id}", "/api/v1/tenants/{id}/admin-contacts",
	"/api/v1/tenants/{id}/billing-report", "/api/v1/tenants/{tenant_id}/reboot-window",
}

var relaySweepRequired200Root = append([]string{"/api/v1/billing/report"}, relaySweepRequired200MSP...)

func (e *relayScopeEnv) stewardsOf(tenants ...string) []string {
	out := make([]string, 0, len(tenants))
	for _, id := range tenants {
		out = append(out, e.stewards[id])
	}
	return out
}

func (e *relayScopeEnv) childKeyID(t *testing.T) string {
	key := NewEphemeralTestKey(t, e.srv, []string{"steward:list"}, "client-1", time.Hour)
	id := e.srv.keyCache[key].ID
	require.NotEmpty(t, id)
	return id
}

func requireSweepClean(t *testing.T, out sweepOutcome, required ...[]string) {
	t.Helper()
	assert.Empty(t, out.leaks, "values of other tenants reached the locked relay principal")
	assert.Empty(t, out.namedServed, "requests naming another tenant were served")
	for _, list := range required {
		for _, tpl := range list {
			assert.True(t, out.ok[tpl], "GET %s must answer 200 to the locked relay principal", tpl)
		}
	}
}

func TestRelayExactTenantLock_Sweep(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	childKey := env.childKeyID(t)
	forbidden := append(env.stewardsOf("client-1", "msp-b", testRootTenantID), "client-1", "msp-b", childKey)

	out := env.relaySweepCaller(t, "msp-a", forbidden, []string{"client-1", "msp-b"}).sweep(t, env.srv)
	requireSweepClean(t, out, relaySweepRequired200MSP)

	for _, probe := range [][2]string{
		{"/api/v1/stewards/" + env.stewards["client-1"], "/api/v1/stewards/no-such-steward"},
		{"/api/v1/stewards/" + env.stewards["msp-b"], "/api/v1/stewards/no-such-steward"},
		{"/api/v1/tenants/client-1", "/api/v1/tenants/no-such-tenant"},
		{"/api/v1/tenants/msp-b", "/api/v1/tenants/no-such-tenant"},
		{"/api/v1/tenants/client-1/billing-report", "/api/v1/tenants/no-such-tenant/billing-report"},
	} {
		env.grant(t, "dev-probe", "msp-a", "exec-probe-"+probe[0], []string{"steward:read", "tenant:read", "tenant:billing-read"})
		got := env.call(t, "dev-probe", "exec-probe-"+probe[0], http.MethodGet, probe[0], "")
		missing := env.call(t, "dev-probe", "exec-probe-"+probe[0], http.MethodGet, probe[1], "")
		assert.Equal(t, missing.status, got.status, "GET %s must answer as for a missing id", probe[0])
		assert.Equal(t, missing.code(t), got.code(t), "GET %s must answer as for a missing id", probe[0])
	}
}

// reportDeviceProbe asks the reports routes about one device: the compliance status
// read by device_id and a generated report naming the device.
func reportDeviceProbe(t *testing.T, get func(method, path, body string) relayResult, device string) (status, generate relayResult) {
	t.Helper()
	status = get(http.MethodGet, "/api/v1/reports/compliance/status?device_id="+device, "")
	generate = get(http.MethodPost, "/api/v1/reports/generate",
		`{"type":"compliance","template":"compliance-summary","format":"json","device_ids":["`+device+`"]}`)
	return status, generate
}

// The reports routes judge a device by its tenant through the ancestry function a
// production controller hands the reports handler (the tenant manager's own). A
// relay principal locked to msp-a or to root is refused another tenant's device
// exactly as an unknown device, and reads its own; an msp-a API key still reads the
// child's device.
func TestRelayExactTenantLock_ReportsDeviceBoundary(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	for _, tc := range []struct {
		locked string
		others []string
	}{
		{"msp-a", []string{"client-1", "msp-b"}},
		{testRootTenantID, []string{"msp-a", "client-1", "msp-b"}},
	} {
		device := "dev-reports-" + tc.locked
		env.grant(t, device, tc.locked, "exec-"+device, []string{"report:read", "report:generate"})
		get := func(method, path, body string) relayResult {
			return env.call(t, device, "exec-"+device, method, path, b64(body))
		}
		missStatus, missGen := reportDeviceProbe(t, get, "no-such-steward")
		require.NotEqual(t, http.StatusOK, missStatus.status)
		for _, other := range tc.others {
			st, gen := reportDeviceProbe(t, get, env.stewards[other])
			assert.Equal(t, missStatus.status, st.status, "locked %s: compliance status of %s's device", tc.locked, other)
			assert.Equal(t, missGen.status, gen.status, "locked %s: report naming %s's device", tc.locked, other)
		}
		own, _ := reportDeviceProbe(t, get, env.stewards[tc.locked])
		assert.Equal(t, http.StatusOK, own.status, "locked %s reads its own device: %s", tc.locked, own.body)
	}

	key := NewEphemeralTestKey(t, env.srv, []string{"report:read", "report:generate"}, "msp-a", time.Hour)
	apiGet := func(method, path, body string) relayResult {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-API-Key", key)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		env.srv.GetRouter().ServeHTTP(rec, req)
		return relayResult{status: rec.Code, body: rec.Body.Bytes()}
	}
	st, _ := reportDeviceProbe(t, apiGet, env.stewards["client-1"])
	assert.Equal(t, http.StatusOK, st.status, "an msp-a API key still reads its child's device: %s", st.body)
}

// A relay principal locked to the ROOT tenant sees nothing of any tenant below it.
func TestRelayExactTenantLock_SweepInRootTenant(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	others := []string{"msp-a", "client-1", "msp-b"}
	forbidden := append(env.stewardsOf(others...), append(others, env.childKeyID(t))...)

	out := env.relaySweepCaller(t, testRootTenantID, forbidden, others).sweep(t, env.srv)
	requireSweepClean(t, out, relaySweepRequired200Root)
}

// The same sweep by an API key of msp-a sees the child on the leak-capable routes,
// which proves the sweep can see a leak, and that the lock changes nothing for any
// principal other than a relay principal.
func TestRelayExactTenantLock_SweepSeesLeaksOfOtherPrincipals(t *testing.T) {
	t.Parallel()
	env := newRelayScopeEnv(t)
	forbidden := append(env.stewardsOf("client-1"), "client-1")

	out := env.apiKeySweepCaller(t, "msp-a", forbidden).sweep(t, env.srv)
	for _, tpl := range []string{"/api/v1/stewards", "/api/v1/stewards/connections/all", "/api/v1/tenants", "/api/v1/tenants/{id}/billing-report"} {
		assert.NotEmpty(t, out.leaks[tpl], "an msp-a API key must still see its child on GET %s", tpl)
	}

	key := NewEphemeralTestKey(t, env.srv, []string{"steward:read", "tenant:read"}, "msp-a", time.Hour)
	for _, path := range []string{"/api/v1/stewards/" + env.stewards["client-1"], "/api/v1/tenants/client-1"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("X-API-Key", key)
		rec := httptest.NewRecorder()
		env.srv.GetRouter().ServeHTTP(rec, req)
		assert.Equal(t, http.StatusOK, rec.Code, "an msp-a API key still reads %s: %s", path, rec.Body.String())
	}
}
