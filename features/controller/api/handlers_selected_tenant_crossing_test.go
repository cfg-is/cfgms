// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/modules/hyperv"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/registration"
	"github.com/cfgis/cfgms/pkg/session"
	blob "github.com/cfgis/cfgms/pkg/storage/interfaces/blob"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// prepareSelectedTenantServer wires a crossing store and a client tenant
// ("msp-sel", beneath the root) onto server for Issue #4571's tests.
func prepareSelectedTenantServer(t *testing.T, server *Server) {
	t.Helper()
	wireCrossingStore(t, server)
	require.NoError(t, ensureTestRootTenant(context.Background(), server.tenantManager))
	_, err := server.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: "msp-sel", ParentID: testRootTenantID})
	require.NoError(t, err)
}

func grantSelectedTenantCrossing(t *testing.T, server *Server, principalID string) {
	t.Helper()
	now := time.Now()
	require.NoError(t, server.tenantCrossingStore.CreateTenantCrossing(context.Background(), &business.TenantCrossing{
		ID: "grant-sel-" + principalID, TenantID: "msp-sel",
		Kind: business.TenantCrossingKindGrant, GrantedBy: "msp-admin",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
}

func rolePayloadJSON(t *testing.T) []byte {
	t.Helper()
	return validRolePayload("sel-role", "tag:sel")
}

// TestRoleConfig_RootScopedClientTenant_RequiresCrossing guards Issue #4571: a
// root-scoped caller selecting a client tenant with ?tenant= is challenged
// without a crossing, nothing is stored, and the same request succeeds with one.
// The root tenant itself needs no crossing.
func TestRoleConfig_RootScopedClientTenant_RequiresCrossing(t *testing.T) {
	server := setupRoleConfigServer(t)
	prepareSelectedTenantServer(t, server)
	caller := rootScopedPrincipal("root-operator-sel")

	create := func(tenantID string) *httptest.ResponseRecorder {
		req := requestAsPrincipal(t, http.MethodPost, "/api/v1/roles?tenant="+tenantID, "", caller, rolePayloadJSON(t))
		rec := httptest.NewRecorder()
		server.handleCreateRoleConfig(rec, req)
		return rec
	}

	rec := create("msp-sel")
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `required="tenant-crossing"`)

	list := requestAsPrincipal(t, http.MethodGet, "/api/v1/roles?tenant=msp-sel", "", caller, nil)
	listRec := httptest.NewRecorder()
	server.handleListRoleConfigs(listRec, list)
	assert.Equal(t, http.StatusUnauthorized, listRec.Code, "reading a client tenant's roles needs a crossing too")

	assert.Equal(t, http.StatusCreated, create(testRootTenantID).Code, "the root tenant itself needs no crossing")

	grantSelectedTenantCrossing(t, server, caller.ID)
	assert.Equal(t, http.StatusCreated, create("msp-sel").Code, "with an active crossing the role is created")
}

// TestRegistrationToken_RootScopedClientTenant_RequiresCrossing guards Issue #4571:
// minting an enrollment token for a client tenant needs a crossing.
func TestRegistrationToken_RootScopedClientTenant_RequiresCrossing(t *testing.T) {
	server, _ := setupTestServerWithTokenStore(t)
	prepareSelectedTenantServer(t, server)
	caller := rootScopedPrincipal("root-operator-sel")

	create := func() *httptest.ResponseRecorder {
		body, err := json.Marshal(registration.TokenCreateRequest{
			TenantID: "msp-sel", ControllerURL: "grpc://controller.example.com:7443", ExpiresIn: "1d",
		})
		require.NoError(t, err)
		req := requestAsPrincipal(t, http.MethodPost, "/api/v1/registration/tokens", "", caller, body)
		rec := httptest.NewRecorder()
		server.handleCreateRegistrationToken(rec, req)
		return rec
	}

	rec := create()
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())

	grantSelectedTenantCrossing(t, server, caller.ID)
	assert.Equal(t, http.StatusCreated, create().Code)
}

// TestIPTrust_RootScopedClientTenant_RequiresCrossing guards Issue #4571: adding a
// registration IP-trust range for a client tenant needs a crossing.
func TestIPTrust_RootScopedClientTenant_RequiresCrossing(t *testing.T) {
	server, store := newIPTrustServer(t)
	prepareSelectedTenantServer(t, server)
	caller := rootScopedPrincipal("root-operator-sel")

	add := func() *httptest.ResponseRecorder {
		body, err := json.Marshal(map[string]interface{}{"tenant_id": "msp-sel", "cidr": "198.51.100.0/24"})
		require.NoError(t, err)
		req := requestAsPrincipal(t, http.MethodPost, "/api/v1/registration/ip-trust", "", caller, body)
		rec := httptest.NewRecorder()
		server.handleAddIPTrust(rec, req)
		return rec
	}

	rec := add()
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	ranges, err := store.ListTrustedRanges(context.Background(), "msp-sel")
	require.NoError(t, err)
	assert.Empty(t, ranges, "a refused add stores nothing")

	grantSelectedTenantCrossing(t, server, caller.ID)
	assert.Less(t, add().Code, 300, "with an active crossing the range is added")
}

// TestHypervProfile_RootScopedClientTenant_RequiresCrossing guards Issue #4571:
// profiles drive VM provisioning in a tenant, so a root-scoped caller selecting a
// client tenant with ?tenant= needs a crossing.
func TestHypervProfile_RootScopedClientTenant_RequiresCrossing(t *testing.T) {
	server := setupHypervProfileServer(t)
	prepareSelectedTenantServer(t, server)
	caller := rootScopedPrincipal("root-operator-sel")

	create := func() *httptest.ResponseRecorder {
		req := requestAsPrincipal(t, http.MethodPost, "/api/v1/hyperv/profiles?tenant=msp-sel", "", caller, validHypervProfilePayload("sel-profile"))
		rec := httptest.NewRecorder()
		server.handleCreateHypervProfile(rec, req)
		return rec
	}

	rec := create()
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())

	grantSelectedTenantCrossing(t, server, caller.ID)
	assert.Equal(t, http.StatusCreated, create().Code)
}

func saveSelectedTenantToken(t *testing.T, store registration.Store, tenantID string) *registration.Token {
	t.Helper()
	token, err := registration.CreateToken(&registration.TokenCreateRequest{
		TenantID: tenantID, ControllerURL: "grpc://controller.example.com:7443", ExpiresIn: "1d",
	})
	require.NoError(t, err)
	require.NoError(t, store.SaveToken(context.Background(), token))
	return token
}

func listTokenTenants(t *testing.T, server *Server, caller *Principal) []string {
	t.Helper()
	req := requestAsPrincipal(t, http.MethodGet, "/api/v1/registration/tokens", "", caller, nil)
	rec := httptest.NewRecorder()
	server.handleListRegistrationTokens(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp TokenListResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	tenants := make([]string, 0, len(resp.Tokens))
	for _, tok := range resp.Tokens {
		tenants = append(tenants, tok.TenantID)
	}
	return tenants
}

// TestRegistrationToken_RootScopedListAll_HidesUncrossedTenants guards the #4575
// review: a root-scoped list with no tenant_id shows the root tenant's tokens and
// crossed tenants' only — never an uncrossed client tenant's.
func TestRegistrationToken_RootScopedListAll_HidesUncrossedTenants(t *testing.T) {
	server, store := setupTestServerWithTokenStore(t)
	prepareSelectedTenantServer(t, server)
	saveSelectedTenantToken(t, store, testRootTenantID)
	saveSelectedTenantToken(t, store, "msp-sel")
	caller := rootScopedPrincipal("root-operator-sel")

	assert.Equal(t, []string{testRootTenantID}, listTokenTenants(t, server, caller), "uncrossed tenants' tokens are hidden")

	grantSelectedTenantCrossing(t, server, caller.ID)
	assert.ElementsMatch(t, []string{testRootTenantID, "msp-sel"}, listTokenTenants(t, server, caller))
}

// TestRegistrationToken_RootScopedTokenRoutes_RequireCrossing locks in the gate on
// the token-addressed routes: without a crossing, get/delete/revoke on a client
// tenant's token and rotate of a client tenant are refused and the token remains.
func TestRegistrationToken_RootScopedTokenRoutes_RequireCrossing(t *testing.T) {
	server, store := setupTestServerWithTokenStore(t)
	prepareSelectedTenantServer(t, server)
	token := saveSelectedTenantToken(t, store, "msp-sel")
	caller := rootScopedPrincipal("root-operator-sel")

	routes := []struct {
		name    string
		method  string
		path    string
		vars    map[string]string
		handler func(http.ResponseWriter, *http.Request)
	}{
		{"get", http.MethodGet, "/api/v1/registration/tokens/x", map[string]string{"token": token.Token}, server.handleGetRegistrationToken},
		{"revoke", http.MethodPost, "/api/v1/registration/tokens/x/revoke", map[string]string{"token": token.Token}, server.handleRevokeRegistrationToken},
		{"rotate", http.MethodPost, "/api/v1/registration/tokens/msp-sel/rotate", map[string]string{"tenant_id": "msp-sel"}, server.handleRotateRegistrationToken},
		{"delete", http.MethodDelete, "/api/v1/registration/tokens/x", map[string]string{"token": token.Token}, server.handleDeleteRegistrationToken},
	}
	for _, rt := range routes {
		t.Run(rt.name, func(t *testing.T) {
			req := mux.SetURLVars(requestAsPrincipal(t, rt.method, rt.path, "", caller, []byte("{}")), rt.vars)
			rec := httptest.NewRecorder()
			rt.handler(rec, req)
			assert.Contains(t, []int{http.StatusUnauthorized, http.StatusNotFound}, rec.Code,
				"%s on an uncrossed client tenant must be refused: %s", rt.name, rec.Body.String())
		})
	}

	stored, err := store.GetToken(context.Background(), token.Token)
	require.NoError(t, err, "the token survives every refused request")
	assert.False(t, stored.Revoked, "the token was not revoked")
}

// selectedTenantOp is one request a route answers: call sends it as principal p and
// admitted is the status an admitted caller (the positive control) gets.
type selectedTenantOp struct {
	call     func(p *Principal) *httptest.ResponseRecorder
	admitted int
}

// selectedTenantRoute is one route family over a real server and real stores, with
// "msp-sel" as the selected tenant. stored reads the client tenant's store directly
// and returns the identifiers it holds; seed puts one record there as an admitted
// principal and returns text that identifies it in a response body.
type selectedTenantRoute struct {
	ops    map[string]selectedTenantOp
	seed   func() string
	stored func() []string
}

// unmarkedRootPrincipal is a root principal with no boundary marker and no certificate:
// ADR-025 Amendment 4 A4.2 refuses it on every tenant it names.
func unmarkedRootPrincipal() *Principal {
	return &Principal{
		ID: "unmarked-root-sel", Name: "session:unmarked-root-sel", Assurance: session.AssuranceBasic,
		GlobalScope: true, TenantID: "", RootScoped: false, AccountBound: false,
	}
}

// certificateRootPrincipal is the administrator fixture the same request is admitted
// for: certRootAdminPrincipal with no tenant of its own, because requestAsPrincipal
// derives the root request scope from an empty TenantID.
func certificateRootPrincipal() *Principal {
	p := certRootAdminPrincipal("cert-root-sel")
	p.TenantID = ""
	return p
}

// namedHandlerCall returns a call of handler h with method, path and body as the given
// principal, with the {name} route variable set to name.
func namedHandlerCall(t *testing.T, method, path, name string, body []byte, h http.HandlerFunc) func(*Principal) *httptest.ResponseRecorder {
	return func(p *Principal) *httptest.ResponseRecorder {
		req := mux.SetURLVars(requestAsPrincipal(t, method, path, "", p, body), map[string]string{"name": name})
		rec := httptest.NewRecorder()
		h(rec, req)
		return rec
	}
}

func selectedRoleRoute(t *testing.T) selectedTenantRoute {
	server := setupRoleConfigServer(t)
	prepareSelectedTenantServer(t, server)
	create := namedHandlerCall(t, http.MethodPost, "/api/v1/roles?tenant=msp-sel", "", validRolePayload("sel-role", "tag:sel"), server.handleCreateRoleConfig)
	return selectedTenantRoute{
		ops: map[string]selectedTenantOp{
			"create": {create, http.StatusCreated},
			"get":    {namedHandlerCall(t, http.MethodGet, "/api/v1/roles/sel-role?tenant=msp-sel", "sel-role", nil, server.handleGetRoleConfig), http.StatusOK},
			"list":   {namedHandlerCall(t, http.MethodGet, "/api/v1/roles?tenant=msp-sel", "", nil, server.handleListRoleConfigs), http.StatusOK},
			"delete": {namedHandlerCall(t, http.MethodDelete, "/api/v1/roles/sel-role?tenant=msp-sel", "sel-role", nil, server.handleDeleteRoleConfig), http.StatusOK},
		},
		seed: func() string {
			require.Equal(t, http.StatusCreated, create(certificateRootPrincipal()).Code)
			return "sel-role"
		},
		stored: func() []string {
			entries, err := server.roleConfigStore.ListConfigs(context.Background(), &cfgconfig.ConfigFilter{TenantID: "msp-sel", Namespace: "role-policies"})
			require.NoError(t, err)
			names := []string{}
			for _, e := range entries {
				names = append(names, e.Key.Name)
			}
			return names
		},
	}
}

func selectedHypervRoute(t *testing.T) selectedTenantRoute {
	server := setupHypervProfileServer(t)
	prepareSelectedTenantServer(t, server)
	create := namedHandlerCall(t, http.MethodPost, "/api/v1/hyperv/profiles?tenant=msp-sel", "", validHypervProfilePayload("sel-profile"), server.handleCreateHypervProfile)
	return selectedTenantRoute{
		ops: map[string]selectedTenantOp{
			"create": {create, http.StatusCreated},
			"get":    {namedHandlerCall(t, http.MethodGet, "/api/v1/hyperv/profiles/sel-profile?tenant=msp-sel", "sel-profile", nil, server.handleGetHypervProfile), http.StatusOK},
			"list":   {namedHandlerCall(t, http.MethodGet, "/api/v1/hyperv/profiles?tenant=msp-sel", "", nil, server.handleListHypervProfiles), http.StatusOK},
			"delete": {namedHandlerCall(t, http.MethodDelete, "/api/v1/hyperv/profiles/sel-profile?tenant=msp-sel", "sel-profile", nil, server.handleDeleteHypervProfile), http.StatusOK},
		},
		seed: func() string {
			require.Equal(t, http.StatusCreated, create(certificateRootPrincipal()).Code)
			return "sel-profile"
		},
		stored: func() []string {
			names, err := hyperv.NewConfigBackedProfileStore(server.hypervProfileConfigStore, "msp-sel").ListProfiles(context.Background())
			require.NoError(t, err)
			return append([]string{}, names...)
		},
	}
}

func selectedInstallerRoute(t *testing.T) selectedTenantRoute {
	server, store := setupTestServerWithBlobStore(t)
	prepareSelectedTenantServer(t, server)
	content := []byte("client-binary")
	do := func(method, path string, body []byte, h http.HandlerFunc) func(*Principal) *httptest.ResponseRecorder {
		return func(p *Principal) *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			h(rec, installerRequestAs(t, method, path, p, body, "linux", "amd64"))
			return rec
		}
	}
	upload := do(http.MethodPut, signedInstallerPath(t, "/api/v1/installer/artifacts/linux/amd64?tenant=msp-sel", content, testInstallerVersion, "linux", "amd64"), content, server.handleUploadInstallerArtifact)
	return selectedTenantRoute{
		ops: map[string]selectedTenantOp{
			// The admitted caller passes the selected-tenant check; the upload is then
			// refused because only the root tenant publishes installers.
			"upload": {upload, http.StatusForbidden},
			"get":    {do(http.MethodGet, "/api/v1/installer/artifacts/linux/amd64?tenant=msp-sel", nil, server.handleGetInstallerArtifact), http.StatusOK},
			"list":   {do(http.MethodGet, "/api/v1/installer/artifacts?tenant=msp-sel", nil, server.handleListInstallerArtifacts), http.StatusOK},
			"delete": {do(http.MethodDelete, "/api/v1/installer/artifacts/linux/amd64?tenant=msp-sel", nil, server.handleDeleteInstallerArtifact), http.StatusNoContent},
		},
		seed: func() string {
			putInstaller(t, store, "msp-sel", "linux-amd64", content)
			sum := sha256.Sum256(content)
			return hex.EncodeToString(sum[:])
		},
		stored: func() []string {
			metas, err := store.ListBlobs(context.Background(), blob.BlobKey{TenantID: "msp-sel", Namespace: "installers"})
			require.NoError(t, err)
			names := []string{}
			for _, m := range metas {
				names = append(names, m.Key.Name)
			}
			return names
		},
	}
}

func selectedTokenRoute(t *testing.T) selectedTenantRoute {
	server, store := setupTestServerWithTokenStore(t)
	prepareSelectedTenantServer(t, server)
	return selectedTenantRoute{
		ops: map[string]selectedTenantOp{
			"list": {func(p *Principal) *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				server.handleListRegistrationTokens(rec, requestAsPrincipal(t, http.MethodGet, "/api/v1/registration/tokens?tenant_id=msp-sel", "", p, nil))
				return rec
			}, http.StatusOK},
		},
		seed: func() string {
			return saveSelectedTenantToken(t, store, "msp-sel").ID
		},
		stored: func() []string {
			tokens, err := store.ListTokens(context.Background(), "msp-sel")
			require.NoError(t, err)
			ids := []string{}
			for _, tok := range tokens {
				ids = append(ids, tok.Token)
			}
			return ids
		},
	}
}

func selectedIPTrustRoute(t *testing.T) selectedTenantRoute {
	server, store := newIPTrustServer(t)
	prepareSelectedTenantServer(t, server)
	return selectedTenantRoute{
		ops: map[string]selectedTenantOp{
			"list": {func(p *Principal) *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				server.handleListIPTrust(rec, requestAsPrincipal(t, http.MethodGet, "/api/v1/registration/ip-trust?tenant_id=msp-sel", "", p, nil))
				return rec
			}, http.StatusOK},
		},
		seed: func() string {
			require.NoError(t, store.AddTrustedRange(context.Background(), "msp-sel", "198.51.100.0/24", false))
			return "198.51.100.0/24"
		},
		stored: func() []string {
			ranges, err := store.ListTrustedRanges(context.Background(), "msp-sel")
			require.NoError(t, err)
			cidrs := []string{}
			for _, r := range ranges {
				cidrs = append(cidrs, r.CIDR)
			}
			return cidrs
		},
	}
}

func selectedAutomationGrantRoute(t *testing.T) selectedTenantRoute {
	f := newGrantRoutesFixture(t)
	prepareSelectedTenantServer(t, f.srv)
	return selectedTenantRoute{
		ops: map[string]selectedTenantOp{
			"list": {func(p *Principal) *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				f.srv.handleListAutomationGrants(rec, requestAsPrincipal(t, http.MethodGet, grantsPath+"?tenant=msp-sel", "", p, nil))
				return rec
			}, http.StatusOK},
		},
		seed: func() string {
			g, _ := f.newGrant(t, "msp-sel")
			return g.ID
		},
		stored: func() []string {
			grants, err := f.store.List(context.Background(), []string{"msp-sel"})
			require.NoError(t, err)
			return grantIDsOf(grants)
		},
	}
}

func selectedWorkflowRoute(t *testing.T) selectedTenantRoute {
	_, router, configStore, _ := rootTenantWorkflowFixture(t)
	serve := func(method, path string, body []byte) func(*Principal) *httptest.ResponseRecorder {
		return func(p *Principal) *httptest.ResponseRecorder {
			return serveWorkflowAs(router, requestAsPrincipal(t, method, path, "", p, body))
		}
	}
	create := serve(http.MethodPost, "/workflows?tenant=msp-sel", minimalWorkflowBody("client-wf"))
	return selectedTenantRoute{
		ops: map[string]selectedTenantOp{
			"create": {create, http.StatusCreated},
			"list":   {serve(http.MethodGet, "/workflows?tenant=msp-sel", nil), http.StatusOK},
		},
		seed: func() string {
			require.Equal(t, http.StatusCreated, create(certificateRootPrincipal()).Code)
			return "client-wf"
		},
		stored: func() []string {
			list, err := workflow.NewWorkflowStore(configStore, "msp-sel").ListWorkflows(context.Background())
			require.NoError(t, err)
			names := []string{}
			for _, wf := range list {
				names = append(names, wf.Name)
			}
			return names
		},
	}
}

func selectedTriggerRoute(t *testing.T) selectedTenantRoute {
	_, router, mgr := triggerTenantFixture(t)
	serve := func(method, path string, body []byte) func(*Principal) *httptest.ResponseRecorder {
		return func(p *Principal) *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, requestAsPrincipal(t, method, path, "", p, body))
			return rec
		}
	}
	create := serve(http.MethodPost, "/triggers?tenant=msp-sel", scheduleTriggerBody(t, "client-nightly"))
	return selectedTenantRoute{
		ops: map[string]selectedTenantOp{
			"create": {create, http.StatusCreated},
			"list":   {serve(http.MethodGet, "/triggers?tenant=msp-sel", nil), http.StatusOK},
		},
		seed: func() string {
			require.Equal(t, http.StatusCreated, create(certificateRootPrincipal()).Code)
			return "client-nightly"
		},
		stored: func() []string { return storedTriggerIDs(t, mgr) },
	}
}

// TestSelectedTenant_UnmarkedRootPrincipal_Refused guards ADR-025 Amendment 4 A4.2 on
// every route that selects a tenant: a root principal with no boundary marker and no
// certificate is answered 404 TENANT_NOT_FOUND, and nothing is read or written. Each
// row also sends the same request as a certificate root principal, which the route
// admits, so a 404 cannot come from anything but the selected-tenant check.
func TestSelectedTenant_UnmarkedRootPrincipal_Refused(t *testing.T) {
	t.Parallel()
	routes := []struct {
		name string
		make func(t *testing.T) selectedTenantRoute
		ops  []string
	}{
		{"role configs", selectedRoleRoute, []string{"create", "get", "list", "delete"}},
		{"hyperv profiles", selectedHypervRoute, []string{"create", "get", "list", "delete"}},
		{"installer artifacts", selectedInstallerRoute, []string{"upload", "get", "list", "delete"}},
		{"registration tokens", selectedTokenRoute, []string{"list"}},
		{"ip trust", selectedIPTrustRoute, []string{"list"}},
		{"automation grants", selectedAutomationGrantRoute, []string{"list"}},
		{"workflows", selectedWorkflowRoute, []string{"create", "list"}},
		{"triggers", selectedTriggerRoute, []string{"create", "list"}},
	}
	for _, rt := range routes {
		for _, opName := range rt.ops {
			t.Run(rt.name+"/"+opName, func(t *testing.T) {
				route := rt.make(t)
				op := route.ops[opName]
				writes := opName == "create" || opName == "upload"

				var seeded string
				if writes {
					require.Empty(t, route.stored(), "the client tenant starts empty")
				} else {
					seeded = route.seed()
					require.NotEmpty(t, route.stored(), "the client tenant holds a record")
				}
				before := route.stored()

				rec := op.call(unmarkedRootPrincipal())
				require.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
				var resp ErrorResponse
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp), rec.Body.String())
				require.NotNil(t, resp.Error, rec.Body.String())
				assert.Equal(t, "TENANT_NOT_FOUND", resp.Error.Code)
				if seeded != "" {
					assert.NotContains(t, rec.Body.String(), seeded, "the refusal discloses nothing of the record")
				}
				assert.Equal(t, before, route.stored(), "a refused request reads and writes nothing")

				// Positive control: the certificate root principal is admitted, so the 404
				// above came from the selected-tenant check.
				ctl := op.call(certificateRootPrincipal())
				require.Equal(t, op.admitted, ctl.Code, ctl.Body.String())
				switch opName {
				case "upload":
					assert.Contains(t, ctl.Body.String(), "INSTALLER_UPLOAD_ROOT_ONLY")
					assert.Empty(t, route.stored(), "no installer is stored for a client tenant")
				case "create":
					assert.NotEmpty(t, route.stored(), "the admitted request writes the record")
				case "delete":
					assert.Empty(t, route.stored(), "the admitted request deletes the record")
				default:
					assert.Contains(t, ctl.Body.String(), seeded, "the admitted read returns the record the refusal withheld")
				}
			})
		}
	}
}

// selectedTenantRequest builds a request whose context carries a root scope and
// principal (none when nil), as authenticationMiddleware sets them for a root caller.
func selectedTenantRequest(principal *Principal) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/roles", nil)
	ctx := context.WithValue(req.Context(), ctxkeys.TenantScopeKey, ctxkeys.NewRootScope())
	if principal != nil {
		ctx = context.WithValue(ctx, principalContextKey, principal)
	}
	return req.WithContext(ctx)
}

// assertSelectedTenantAnswer calls authorizeSelectedTenant for tenantID as principal
// and checks that it admits the tenant exactly on tenantAuthAllowed, writes the
// crossing challenge exactly on tenantAuthNeedsCrossing and 404 TENANT_NOT_FOUND
// exactly on tenantAuthDenied.
func assertSelectedTenantAnswer(t *testing.T, server *Server, principal *Principal, tenantID string, want tenantAuthDecision) {
	t.Helper()
	rec := httptest.NewRecorder()
	admitted := server.authorizeSelectedTenant(rec, selectedTenantRequest(principal), tenantID)
	assert.Equal(t, want == tenantAuthAllowed, admitted, "admitted")
	challenged := strings.Contains(rec.Header().Get("WWW-Authenticate"), `required="tenant-crossing"`)
	assert.Equal(t, want == tenantAuthNeedsCrossing, challenged, "crossing challenge written")
	switch want {
	case tenantAuthAllowed:
		assert.Empty(t, rec.Body.String(), "an admitted caller gets no response from the helper")
	case tenantAuthNeedsCrossing:
		assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	default:
		assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
		var resp ErrorResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.Equal(t, "TENANT_NOT_FOUND", resp.Error.Code)
	}
}

// TestAuthorizeSelectedTenant_MatchesAuthorizeTenantAccess is a [REQUIRED TEST] of
// epic #7177: for every principal shape, authorizeSelectedTenant admits a named tenant
// exactly when authorizeTenantAccess returns tenantAuthAllowed and writes the crossing
// challenge exactly when it returns tenantAuthNeedsCrossing. want pins the decision for
// the client tenant msp-sel so the comparison cannot pass on a degenerate answer.
func TestAuthorizeSelectedTenant_MatchesAuthorizeTenantAccess(t *testing.T) {
	server := setupTestServer(t)
	prepareSelectedTenantServer(t, server)
	_, err := server.tenantManager.CreateTenant(context.Background(), &tenant.TenantRequest{ID: "msp-other", ParentID: testRootTenantID})
	require.NoError(t, err)
	// A break-glass crossing admits only its own principal (a grant would admit every
	// root principal), so the "without a crossing" shapes stay uncrossed.
	crossed := rootScopedPrincipal("root-operator-crossed")
	now := time.Now()
	require.NoError(t, server.tenantCrossingStore.CreateTenantCrossing(context.Background(), &business.TenantCrossing{
		ID: "break-glass-sel", TenantID: "msp-sel", PrincipalID: crossed.ID,
		Kind: business.TenantCrossingKindBreakGlass, GrantedBy: crossed.ID, Justification: "matrix test",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))

	tenantScoped := func(id, tenantID string) *Principal {
		return &Principal{ID: id, Name: "session:" + id, Assurance: session.AssuranceStrong, TenantID: tenantID, AccountBound: true}
	}
	shapes := []struct {
		name      string
		principal *Principal
		want      tenantAuthDecision
	}{
		{"root-scoped without a crossing", rootScopedPrincipal("root-operator-uncrossed"), tenantAuthNeedsCrossing},
		{"root-scoped with an active crossing", crossed, tenantAuthAllowed},
		{"account-bound low-assurance root without a crossing", accountBoundLowAssuranceRootPrincipal("root-session-low"), tenantAuthNeedsCrossing},
		{"certificate fixture", certificateRootPrincipal(), tenantAuthAllowed},
		{"unmarked root", unmarkedRootPrincipal(), tenantAuthDenied},
		{"tenant-scoped inside its subtree", tenantScoped("msp-sel-admin", "msp-sel"), tenantAuthAllowed},
		{"tenant-scoped outside its subtree", tenantScoped("msp-other-admin", "msp-other"), tenantAuthDenied},
		{"no principal", nil, tenantAuthDenied},
	}
	for _, shape := range shapes {
		t.Run(shape.name, func(t *testing.T) {
			ctx := context.Background()
			require.Equal(t, shape.want, server.authorizeTenantAccess(ctx, shape.principal, "msp-sel"),
				"authorizeTenantAccess decision for msp-sel")
			for _, tenantID := range []string{"msp-sel", "msp-other", testRootTenantID, "no-such-tenant"} {
				t.Run(tenantID, func(t *testing.T) {
					assertSelectedTenantAnswer(t, server, shape.principal, tenantID,
						server.authorizeTenantAccess(ctx, shape.principal, tenantID))
				})
			}
		})
	}
}

// TestAuthorizeSelectedTenant_NilTenantManager is a [REQUIRED TEST] of epic #7177:
// without a tenant manager nothing panics, a boundary-subject root caller keeps the
// crossing challenge, the certificate fixture is still admitted, and every other
// caller gets 404.
func TestAuthorizeSelectedTenant_NilTenantManager(t *testing.T) {
	server := setupTestServer(t)
	server.tenantManager = nil

	cases := []struct {
		name      string
		principal *Principal
		want      tenantAuthDecision
	}{
		{"unmarked root", unmarkedRootPrincipal(), tenantAuthDenied},
		{"root-scoped", rootScopedPrincipal("root-operator-nil-tm"), tenantAuthNeedsCrossing},
		{"account-bound low-assurance root", accountBoundLowAssuranceRootPrincipal("root-session-nil-tm"), tenantAuthNeedsCrossing},
		{"certificate fixture", certificateRootPrincipal(), tenantAuthAllowed},
		{"tenant-scoped", &Principal{ID: "msp-sel-admin", TenantID: "msp-sel", AccountBound: true}, tenantAuthDenied},
		{"no principal", nil, tenantAuthDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				assertSelectedTenantAnswer(t, server, tc.principal, "msp-sel", tc.want)
			})
		})
	}
}
