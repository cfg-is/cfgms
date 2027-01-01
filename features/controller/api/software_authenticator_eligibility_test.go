// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Epic #6825: GET /api/v1/software-authenticator/eligibility, the read-only pre-check
// one cfg run makes before it creates an agent account.

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/session"
)

const eligibilityPath = "/api/v1/software-authenticator/eligibility"

// eligibilityCaller is a human administrator holding account:list, the route's
// permission, and the given extra permissions. An empty tenantID is root scope.
func eligibilityCaller(tenantID string, extra ...string) *Principal {
	return &Principal{ID: "eligibility-admin-" + tenantID, Assurance: session.AssuranceStrong, TenantID: tenantID,
		Permissions: append([]string{"account:list"}, extra...)}
}

// getEligibility sends the GET with no presence token through the real route and the
// real requirePermission middleware.
func (f *flagFixture) getEligibility(query string, p *Principal) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, eligibilityPath+query, nil)
	req = withPrincipal(req, p)
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, req)
	return rec
}

// eligibility decodes a 200 answer.
func (f *flagFixture) eligibility(query string, p *Principal) SoftwareAuthenticatorEligibilityResponse {
	f.tb.Helper()
	rec := f.getEligibility(query, p)
	require.Equal(f.tb, http.StatusOK, rec.Code, rec.Body.String())
	var env struct {
		Data SoftwareAuthenticatorEligibilityResponse `json:"data"`
	}
	require.NoError(f.tb, json.Unmarshal(rec.Body.Bytes(), &env))
	return env.Data
}

// errorBody decodes the error object of a refusal; the envelope's timestamp differs per
// response, the error object must not.
func errorBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var env struct {
		Error map[string]any `json:"error"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env), rec.Body.String())
	require.NotEmpty(t, env.Error, rec.Body.String())
	return env.Error
}

// The route is on the live router, and a caller with only account:list gets an answer
// with no presence token: the pre-check never costs a tap.
func TestSoftwareAuthenticatorEligibility_LiveAndNoTap(t *testing.T) {
	srv := setupTestServer(t)
	var match mux.RouteMatch
	req := httptest.NewRequest(http.MethodGet, eligibilityPath+"?tenant_id=msp-a", nil)
	require.True(t, srv.router.Match(req, &match), "GET /software-authenticator/eligibility must be registered")

	f := newFlagFixture(t)
	rec := f.getEligibility("?tenant_id=msp-a", eligibilityCaller(""))
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Empty(t, rec.Header().Get("WWW-Authenticate"), "no step-up or presence challenge")

	without := &Principal{ID: "no-list", Assurance: session.AssuranceStrong, Permissions: []string{flagPerm}}
	rec = f.getEligibility("?tenant_id=msp-a", without)
	assert.Equal(t, http.StatusForbidden, rec.Code, "account:list is the route's permission: %s", rec.Body.String())
}

func TestSoftwareAuthenticatorEligibility_TenantList(t *testing.T) {
	f := newFlagFixture(t)
	f.srv.SetSoftwareAuthenticatorTenants([]string{"msp-a"})
	root := eligibilityCaller("", flagPerm)

	listed := f.eligibility("?tenant_id=msp-a", root)
	assert.Equal(t, SoftwareAuthenticatorEligibilityResponse{
		TenantID: "msp-a", SoftwareAuthenticatorAllowed: true, CallerMaySetFlag: true,
	}, listed)

	unlisted := f.eligibility("?tenant_id=msp-b", root)
	assert.False(t, unlisted.SoftwareAuthenticatorAllowed, "msp-b is not in the controller.cfg list")
	assert.Empty(t, unlisted.FlagRefusalCode, "the flag may be set ahead of the tenant being listed")
	assert.True(t, unlisted.CallerMaySetFlag)
	assert.False(t, unlisted.TPMRequired)

	// Listing the root tenant does not make it eligible: the rule is the policy's.
	f.srv.SetSoftwareAuthenticatorTenants([]string{testRootTenantID})
	rootTenant := f.eligibility("?tenant_id="+testRootTenantID, root)
	assert.False(t, rootTenant.SoftwareAuthenticatorAllowed)
	assert.Equal(t, errCodeSoftwareAuthenticatorNotAllowed, rootTenant.FlagRefusalCode,
		"the code the PUT route refuses an account in the root tenant with")
}

func TestSoftwareAuthenticatorEligibility_RootAgentSetting(t *testing.T) {
	f := newFlagFixture(t)
	root := eligibilityCaller("", flagPerm)

	off := f.eligibility("?root_scope=true", root)
	assert.Equal(t, SoftwareAuthenticatorEligibilityResponse{
		TenantID: testRootTenantID, RootScope: true, CallerMaySetFlag: true,
		FlagRefusalCode: errCodeSoftwareAuthenticatorNotAllowed, TPMRequired: true,
	}, off)

	f.srv.SetSoftwareAuthenticatorRootAgentAccounts(true)
	on := f.eligibility("?root_scope=true", root)
	assert.Equal(t, SoftwareAuthenticatorEligibilityResponse{
		TenantID: testRootTenantID, RootScope: true, SoftwareAuthenticatorAllowed: true, CallerMaySetFlag: true,
		TPMRequired: true,
	}, on)
}

func TestSoftwareAuthenticatorEligibility_CallerMaySetFlag(t *testing.T) {
	f := newFlagFixture(t)
	f.srv.SetSoftwareAuthenticatorTenants([]string{"client-1"})

	assert.True(t, f.eligibility("?tenant_id=client-1", eligibilityCaller("", flagPerm)).CallerMaySetFlag,
		"root scope holding the permission")
	assert.False(t, f.eligibility("?tenant_id=client-1", eligibilityCaller("")).CallerMaySetFlag,
		"root scope without account:set-software-authenticator")
	tenantAdmin := f.eligibility("?tenant_id=client-1", eligibilityCaller("msp-a", flagPerm))
	assert.False(t, tenantAdmin.CallerMaySetFlag, "a tenant administrator holding the permission is not root scope")
	assert.True(t, tenantAdmin.SoftwareAuthenticatorAllowed, "the policy answer does not depend on the caller")
}

// A tenant out of the caller's reach is answered exactly as an unknown tenant.
func TestSoftwareAuthenticatorEligibility_TenantOutOfReachIsNotFound(t *testing.T) {
	f := newFlagFixture(t)
	f.srv.SetSoftwareAuthenticatorTenants([]string{"msp-b"})
	tenantAdmin := eligibilityCaller("msp-a", flagPerm)

	outOfReach := f.getEligibility("?tenant_id=msp-b", tenantAdmin)
	unknown := f.getEligibility("?tenant_id=no-such-tenant", tenantAdmin)
	require.Equal(t, http.StatusNotFound, outOfReach.Code, outOfReach.Body.String())
	require.Equal(t, http.StatusNotFound, unknown.Code, unknown.Body.String())
	assert.Equal(t, errorBody(t, unknown), errorBody(t, outOfReach), "the two refusals are indistinguishable")
	assert.Equal(t, "TENANT_NOT_FOUND", errorBody(t, unknown)["code"])

	rootUnknown := f.getEligibility("?tenant_id=no-such-tenant", eligibilityCaller("", flagPerm))
	require.Equal(t, http.StatusNotFound, rootUnknown.Code, rootUnknown.Body.String())
	assert.Equal(t, errorBody(t, unknown), errorBody(t, rootUnknown))

	// A tenant caller cannot ask about root scope, which no tenant reaches.
	rec := f.getEligibility("?root_scope=true", tenantAdmin)
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
}

func TestSoftwareAuthenticatorEligibility_RejectsBadQueries(t *testing.T) {
	f := newFlagFixture(t)
	root := eligibilityCaller("", flagPerm)
	for name, query := range map[string]string{
		"neither":             "",
		"both":                "?tenant_id=msp-a&root_scope=true",
		"empty tenant":        "?tenant_id=",
		"root_scope false":    "?root_scope=false",
		"root_scope other":    "?root_scope=1",
		"tenant twice":        "?tenant_id=msp-a&tenant_id=msp-b",
		"root_scope twice":    "?root_scope=true&root_scope=true",
		"empty tenant + root": "?tenant_id=&root_scope=true",
	} {
		t.Run(name, func(t *testing.T) {
			rec := f.getEligibility(query, root)
			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Equal(t, "INVALID_SCOPE", errorBody(t, rec)["code"])
		})
	}
}

// With no tenant store the tenant path cannot be judged and fails closed; root scope is
// judged by the root agent setting alone.
func TestSoftwareAuthenticatorEligibility_FailsClosedWithoutTenantStore(t *testing.T) {
	f := newFlagFixture(t)
	f.srv.SetSoftwareAuthenticatorTenants([]string{"msp-a"})
	f.srv.tenantManager = nil

	rec := f.getEligibility("?tenant_id=msp-a", eligibilityCaller("", flagPerm))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	rec = f.getEligibility("?root_scope=true", eligibilityCaller("", flagPerm))
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// caller_may_set_flag applies the assurance floor requirePermission applies to the PUT
// route for account:set-software-authenticator (Strong): a root caller holding the
// permission below that floor cannot set the flag, so the pre-check says so.
func TestSoftwareAuthenticatorEligibility_CallerMaySetFlagAppliesAssuranceFloor(t *testing.T) {
	t.Parallel()
	f := newFlagFixture(t)
	f.srv.SetSoftwareAuthenticatorTenants([]string{"client-1"})

	for name, tc := range map[string]struct {
		assurance session.AssuranceLevel
		want      bool
	}{
		"strong":  {session.AssuranceStrong, true},
		"basic":   {session.AssuranceBasic, false},
		"machine": {session.AssuranceMachine, false},
	} {
		t.Run(name, func(t *testing.T) {
			caller := eligibilityCaller("", flagPerm)
			caller.ID += name
			caller.Assurance = tc.assurance
			got := f.eligibility("?tenant_id=client-1", caller)
			assert.Equal(t, tc.want, got.CallerMaySetFlag)
			assert.True(t, got.SoftwareAuthenticatorAllowed, "the policy answer does not depend on the caller")

			// The PUT route agrees: below the floor it does not reach the handler.
			f.createAccount("floor-"+name, "client-1")
			rec := f.put("floor-"+name, `{"enabled":true}`, caller, false)
			if tc.want {
				assert.Equal(t, http.StatusUnauthorized, rec.Code, "only the presence tap is missing: %s", rec.Body.String())
				assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `presence="required"`)
			} else {
				assert.NotContains(t, rec.Header().Get("WWW-Authenticate"), `presence="required"`,
					"refused at the assurance floor, before the presence check: %s", rec.Body.String())
				assert.NotEqual(t, http.StatusOK, rec.Code)
			}
		})
	}
}

// A caller without account:list (a root agent principal, for one) is refused with the
// code and permission cfg names in its message.
func TestSoftwareAuthenticatorEligibility_MissingPermissionNamesIt(t *testing.T) {
	f := newFlagFixture(t)
	agent := &Principal{ID: "root-agent", Assurance: session.AssuranceStrong, RootAgent: true,
		Permissions: []string{"workflow:list"}}
	rec := f.getEligibility("?tenant_id=msp-a", agent)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	body := errorBody(t, rec)
	assert.Equal(t, "INSUFFICIENT_PERMISSIONS", body["code"])
	details, _ := body["details"].(map[string]any)
	assert.Equal(t, "account:list", details["permission_id"])
}

// A tenant store that fails the lookup answers 503, not the 404 of an unknown tenant.
func TestSoftwareAuthenticatorEligibility_TenantLookupErrorIsUnavailable(t *testing.T) {
	f := newFlagFixture(t)
	f.srv.SetSoftwareAuthenticatorTenants([]string{"msp-a"})
	v, ok := testTenantStores.Load(f.srv.tenantManager)
	require.True(t, ok)
	f.srv.tenantManager = tenant.NewManager(&failingTenantStore{Store: v.(tenant.Store), failGet: "msp-a"}, nil)

	rec := f.getEligibility("?tenant_id=msp-a", eligibilityCaller("", flagPerm))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "SERVICE_UNAVAILABLE", errorBody(t, rec)["code"])
	assert.Equal(t, "Tenant store not available", errorBody(t, rec)["message"], "the tenant lookup is what failed")

	unknown := f.getEligibility("?tenant_id=no-such-tenant", eligibilityCaller("", flagPerm))
	assert.Equal(t, http.StatusNotFound, unknown.Code, "an unknown tenant is still 404: %s", unknown.Body.String())
}
