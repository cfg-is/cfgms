// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// A tenant account that completes the presence tap reaches only what its own permissions
// and its own tenant allow (Epic #6576). Before the epic only a root-scope principal could
// tap, so some tap-gated handlers did not confine a tenant caller themselves. These tests
// drive each such route through the server's real router with a real tenant account that
// signs in with a passkey and taps, and prove the refusal (status, error code, nothing
// changed in the store) and that a root caller still succeeds.

package api

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

// ttcCaller is one way a passkey account authenticates on the router: its web session
// cookie, a cfg Bearer session or a bound admin certificate.
type ttcCaller struct {
	acct *tptAccount
	auth func(*http.Request)
}

// ttcCookie authenticates as a with its web session and CSRF token.
func ttcCookie(a *tptAccount) ttcCaller {
	return ttcCaller{acct: a, auth: func(req *http.Request) {
		req.AddCookie(&http.Cookie{Name: cookieWebSession, Value: a.session})
		req.AddCookie(&http.Cookie{Name: cookieCSRFSession, Value: a.csrf})
		req.Header.Set(headerCSRFToken, a.csrf)
	}}
}

// ttcBearer issues a cfg Bearer session for a, bound to its passkey and elevated with it
// (Strong), and authenticates with it. A Bearer caller is not cookie-authenticated, so the
// passkey routes treat it as an administrator naming the target account by path.
func (f *tptServer) ttcBearer(t *testing.T, a *tptAccount) ttcCaller {
	t.Helper()
	if f.srv.sessionManager == nil {
		cfg := session.DefaultConfig()
		store := session.NewMemStore(cfg, time.Now)
		t.Cleanup(store.Close)
		f.srv.SetSessionManager(session.NewManager(cfg, store, time.Now))
	}
	ctx := context.Background()
	sess, _, err := f.srv.sessionManager.IssueBound(ctx, a.id, cliLoginConnectionName, a.tenant, false, a.credID, nil)
	require.NoError(t, err)
	_, token, err := f.srv.sessionManager.Elevate(ctx, sess.ID, a.credID, "")
	require.NoError(t, err)
	return ttcCaller{acct: a, auth: func(req *http.Request) {
		req.Header.Set("Authorization", "Bearer "+token)
	}}
}

// ttcMTLS authenticates as a with the admin certificate peer bound to it.
func ttcMTLS(a *tptAccount, peer *x509.Certificate) ttcCaller {
	return ttcCaller{acct: a, auth: func(req *http.Request) {
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{peer}}
	}}
}

// ttcDo sends one request through the real router as c, with an optional presence token.
func (f *tptServer) ttcDo(c ttcCaller, method, path, body, presenceToken string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	c.auth(req)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if presenceToken != "" {
		req.Header.Set(presenceTokenHeader, presenceToken)
	}
	rec := httptest.NewRecorder()
	f.srv.router.ServeHTTP(rec, req)
	return rec
}

// ttcToken runs the presence ceremony as c through the router for exactly one request
// and returns the minted token.
func (f *tptServer) ttcToken(t *testing.T, c ttcCaller, method, path, body, permissionID string) string {
	t.Helper()
	raw, err := json.Marshal(tptBinding(method, path, body, permissionID))
	require.NoError(t, err)
	begin := f.ttcDo(c, http.MethodPost, "/api/v1/webauthn/presence/begin", string(raw), "")
	require.Equal(t, http.StatusOK, begin.Code, "presence begin: %s", begin.Body.String())

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webauthn/presence/finish", f.assertion(t, c.acct, publicKeyChallenge(t, begin)))
	c.auth(req)
	finish := httptest.NewRecorder()
	f.srv.router.ServeHTTP(finish, req)
	require.Equal(t, http.StatusOK, finish.Code, "presence finish: %s", finish.Body.String())
	var resp struct {
		Data map[string]interface{} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(finish.Body.Bytes(), &resp))
	tok, _ := resp.Data["presence_token"].(string)
	require.NotEmpty(t, tok)
	return tok
}

// ttcTapped sends method path body as c with a fresh tap bound to exactly that request.
func (f *tptServer) ttcTapped(t *testing.T, c ttcCaller, method, path, body, permissionID string) *httptest.ResponseRecorder {
	t.Helper()
	return f.ttcDo(c, method, path, body, f.ttcToken(t, c, method, path, body, permissionID))
}

// ttcPasskey gives the stored account username one zero-AAGUID passkey and signs it in
// through the router, as tptAdd does for an account it creates.
func (f *tptServer) ttcPasskey(t *testing.T, username, tenant string) *tptAccount {
	t.Helper()
	ctx := context.Background()
	acct, err := f.srv.loadAccountFromStore(ctx, username, "")
	require.NoError(t, err)
	require.NotNil(t, acct)
	key, pub := webauthntest.NewKey(t)
	credID := []byte("ttc-cred-" + username)
	acct.Credentials = append(acct.Credentials, WebAuthnCredential{
		ID: credID, PublicKey: pub, Label: "hardware", RegisteredAt: time.Now(), AAGUID: make([]byte, 16),
	})
	require.NoError(t, f.srv.persistAccount(ctx, acct, "test"))
	dropAccountCache(f.srv)
	a := &tptAccount{username: username, id: acct.ID, tenant: tenant, key: key, credID: credID}
	f.tptLogin(t, a)
	return a
}

// ttcRoot creates a root-scope account (an implicit administrator) with a passkey and
// signs it in.
func (f *tptServer) ttcRoot(t *testing.T, username string) *tptAccount {
	t.Helper()
	rec := postAccount(t, f.srv, testAdminPrincipal(), AccountRequest{Username: username, RootScope: true})
	require.Equal(t, http.StatusCreated, rec.Code, "create root account: %s", rec.Body.String())
	return f.ttcPasskey(t, username, testRootTenantID)
}

// ttcAccount creates an account with no credential in tenant holding perms.
func (f *tptServer) ttcAccount(t *testing.T, username, tenant string, perms ...string) {
	t.Helper()
	rec := postAccount(t, f.srv, testAdminPrincipal(), AccountRequest{Username: username, TenantID: tenant, Permissions: perms})
	require.Equal(t, http.StatusCreated, rec.Code, "create account: %s", rec.Body.String())
}

// ttcBroadPerms are the permissions of the broader account each test targets: it may
// create accounts and API keys, which the attacking tenant account may not.
var ttcBroadPerms = []string{"account:create", "api-key:create"}

// A tenant account holding webauthn:register, on a cfg Bearer session (the admin path,
// which names the target by path), taps for a passkey registration on a broader account
// of its own tenant: begin and finish are refused 403 PERMISSION_ESCALATION and the
// account gains no credential. The same caller still registers on an account whose
// breadth it holds, and a root caller still registers on a broad account.
func TestTenantTapConfinement_PasskeyRegisterOnBroaderAccountRefused(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	attacker := f.ttcBearer(t, f.tptAdd(t, "ttc-reg", tptTenantA, "webauthn:register"))
	f.ttcAccount(t, "ttc-reg-broad", tptTenantA, ttcBroadPerms...)
	f.ttcAccount(t, "ttc-reg-narrow", tptTenantA)

	for _, step := range []string{"begin", "finish"} {
		path := "/api/v1/accounts/ttc-reg-broad/webauthn/register/" + step
		rec := f.ttcTapped(t, attacker, http.MethodPost, path, "", "webauthn:register")
		require.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", step, rec.Body.String())
		assert.Equal(t, errCodePermissionEscalation, tptReason(t, rec), step)
	}
	assert.Empty(t, f.tptStored(t, "ttc-reg-broad").Credentials, "the broader account gains no passkey")

	narrow := f.ttcTapped(t, attacker, http.MethodPost, "/api/v1/accounts/ttc-reg-narrow/webauthn/register/begin", "", "webauthn:register")
	assert.Equal(t, http.StatusOK, narrow.Code, "an account within the caller's breadth: %s", narrow.Body.String())

	root := f.ttcBearer(t, f.ttcRoot(t, "ttc-reg-root"))
	f.ttcAccount(t, "ttc-reg-root-broad", testRootTenantID, ttcBroadPerms...)
	rec := f.ttcTapped(t, root, http.MethodPost, "/api/v1/accounts/ttc-reg-root-broad/webauthn/register/begin", "", "webauthn:register")
	assert.Equal(t, http.StatusOK, rec.Code, "a root caller: %s", rec.Body.String())
}

// A tenant account holding rollout-automation:set taps for PUT
// /api/v1/rollout-settings/unattended: the cell-wide setting is refused 403 FORBIDDEN,
// stays off and no change is audited. A root caller still changes it. A tenant account
// holding rollout-automation:read still reads it (the value is not a secret: every
// tenant's rollout credential is refused or admitted by it).
func TestTenantTapConfinement_UnattendedRolloutSettingIsRootOnly(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	st, _ := newUnattendedRolloutStore(t)
	f.srv.SetUnattendedRolloutStore(st)
	const path = "/api/v1/rollout-settings/unattended"
	const body = `{"enabled":true}`

	tenant := ttcCookie(f.tptAdd(t, "ttc-unattended", tptTenantA, "rollout-automation:set", "rollout-automation:read"))
	rec := f.ttcTapped(t, tenant, http.MethodPut, path, body, "rollout-automation:set")
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "FORBIDDEN", tptReason(t, rec))
	got, err := st.Get(context.Background())
	require.NoError(t, err)
	assert.False(t, got.Enabled, "the setting is unchanged")
	assert.Empty(t, auditEntriesByAction(t, f.srv, unattendedRolloutAuditAction))

	read := f.ttcDo(tenant, http.MethodGet, path, "", "")
	assert.Equal(t, http.StatusOK, read.Code, read.Body.String())

	root := ttcCookie(f.ttcRoot(t, "ttc-unattended-root"))
	rec = f.ttcTapped(t, root, http.MethodPut, path, body, "rollout-automation:set")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	got, err = st.Get(context.Background())
	require.NoError(t, err)
	assert.True(t, got.Enabled)
}

// An assurance-policy override naming a passkey ceremony permission is refused 400 for
// a tenant caller and for a root caller, and nothing is stored; an override on any other
// permission is still accepted.
func TestTenantTapConfinement_AssurancePolicyRefusesCeremonyOverride(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	apStore := pkgtesting.SetupTestStorage(t).GetAssurancePolicyStore()
	require.NotNil(t, apStore)
	f.srv.SetAssurancePolicyStore(apStore)
	path := "/api/v1/tenants/" + tptTenantA + "/assurance-policy"

	tenant := ttcCookie(f.tptAdd(t, "ttc-policy", tptTenantA, "assurance-policy:set"))
	root := ttcCookie(f.ttcRoot(t, "ttc-policy-root"))
	refused := []string{
		`{"overrides":[{"permission_id":"webauthn:assert-presence","require_user_presence":true}]}`,
		`{"overrides":[{"permission_id":"webauthn:elevate","min_override":"strong"}]}`,
		`{"overrides":[{"permission_id":"account:create","require_user_presence":true},{"permission_id":"webauthn:elevate","require_user_presence":true}]}`,
	}
	// Each caller writes the policy of a tenant it reaches without a crossing: its own.
	for tenantID, c := range map[string]ttcCaller{tptTenantA: tenant, testRootTenantID: root} {
		for _, body := range refused {
			rec := f.ttcDo(c, http.MethodPut, "/api/v1/tenants/"+tenantID+"/assurance-policy", body, "")
			require.Equal(t, http.StatusBadRequest, rec.Code, "%s %s: %s", tenantID, body, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "passkey ceremony", tenantID)
		}
		policy, err := apStore.GetPolicy(context.Background(), tenantID)
		require.NoError(t, err)
		assert.Empty(t, policy.Overrides, "nothing is stored for %s", tenantID)
	}

	rec := f.ttcDo(tenant, http.MethodPut, path, `{"overrides":[{"permission_id":"account:create","require_user_presence":true}]}`, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	policy, err := apStore.GetPolicy(context.Background(), tptTenantA)
	require.NoError(t, err)
	require.Len(t, policy.Overrides, 1)
	assert.Equal(t, "account:create", policy.Overrides[0].PermissionID)
}

// A non-root-scope account whose tenant is the root tenant does not hold the passkey
// ceremonies: its tenant scope covers every MSP tenant with no ADR-025 crossing, so a tap
// would let it reach into every tenant. It is refused at presence begin and at elevate
// begin, and its guarded request into an MSP tenant stays at the presence challenge, as
// before tenant accounts could tap. An MSP account in the same server still taps.
func TestTenantTapConfinement_RootTenantMemberCannotTap(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	member := f.tptAdd(t, "ttc-root-member", testRootTenantID, "account:create")
	stored := f.tptStored(t, "ttc-root-member")
	require.NotNil(t, stored)
	require.False(t, stored.RootScope, "the member is not a root-scope account")
	require.Equal(t, testRootTenantID, stored.TenantID)

	body := tptAccountBody("ttc-root-member-made", tptTenantA)
	begin, finish := f.tap(t, member, tptBinding(http.MethodPost, tptAccountsPath, body, "account:create"))
	require.Equal(t, http.StatusForbidden, begin.Code, begin.Body.String())
	assert.Equal(t, "INSUFFICIENT_PERMISSIONS", errCode(t, begin.Body.Bytes()))
	assert.Nil(t, finish, "no ceremony was begun")

	elevate := f.do(member, http.MethodPost, "/api/v1/webauthn/elevate/begin", "", "", "")
	require.Equal(t, http.StatusForbidden, elevate.Code, elevate.Body.String())
	assert.Equal(t, "INSUFFICIENT_PERMISSIONS", errCode(t, elevate.Body.Bytes()))

	rec := f.do(member, http.MethodPost, tptAccountsPath, body, "", "")
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Nil(t, f.tptStored(t, "ttc-root-member-made"), "nothing is created in the MSP tenant")

	msp := f.tptAdd(t, "ttc-msp-member", tptTenantA, "account:create")
	tok := f.token(t, msp, http.MethodPost, tptAccountsPath, body, "account:create")
	rec = f.do(msp, http.MethodPost, tptAccountsPath, body, tok, "")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
}

// An override on a passkey ceremony that was stored before handleSetAssurancePolicy
// refused them is ignored when a requirement is resolved: the tenant account in that
// tenant still completes the tap, and the guarded request with its token succeeds.
func TestTenantTapConfinement_StoredCeremonyOverrideIsIgnored(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	sm := pkgtesting.SetupTestStorage(t)
	apStore := sm.GetAssurancePolicyStore()
	require.NotNil(t, apStore)
	f.srv.SetAssurancePolicyStore(apStore)
	// The tenant path the resolver walks comes from a real tenant store holding the
	// same hierarchy as the server's tenant tree.
	ts := sm.GetTenantStore()
	require.NotNil(t, ts)
	for _, td := range []*business.TenantData{
		{ID: testRootTenantID, Name: testRootTenantID, Status: business.TenantStatusActive},
		{ID: tptTenantA, Name: tptTenantA, ParentID: testRootTenantID, Status: business.TenantStatusActive},
	} {
		require.NoError(t, ts.CreateTenant(context.Background(), td))
	}
	f.srv.SetTenantStore(ts)
	strong := int(session.AssuranceStrong)
	require.NoError(t, apStore.SetPolicy(context.Background(), &business.AssurancePolicy{
		TenantID: tptTenantA,
		Overrides: []business.AssurancePolicyOverride{
			{PermissionID: "webauthn:assert-presence", RequireUserPresence: true},
			{PermissionID: "webauthn:elevate", MinOverride: &strong, RequireUserPresence: true},
		},
	}))

	for id := range passkeyCeremonyPermissions {
		req, found, err := f.srv.resolveAssuranceRequirement(context.Background(), tptTenantA, id)
		require.NoError(t, err)
		assert.True(t, found)
		assert.Equal(t, permissionAssurance[id], req, "%s resolves to its global floor", id)
	}

	require.NoError(t, apStore.SetPolicy(context.Background(), &business.AssurancePolicy{
		TenantID: tptTenantA,
		Overrides: []business.AssurancePolicyOverride{
			{PermissionID: "webauthn:assert-presence", RequireUserPresence: true},
			{PermissionID: "webauthn:elevate", MinOverride: &strong, RequireUserPresence: true},
			{PermissionID: "account:list", RequireUserPresence: true},
		},
	}))
	listReq, _, err := f.srv.resolveAssuranceRequirement(context.Background(), tptTenantA, "account:list")
	require.NoError(t, err)
	assert.True(t, listReq.RequireUserPresence, "an override on any other permission still applies")

	creator := f.tptAdd(t, "ttc-stored-override", tptTenantA, "account:create")
	body := tptAccountBody("ttc-stored-override-new", tptTenantA)
	tok := f.token(t, creator, http.MethodPost, tptAccountsPath, body, "account:create")
	rec := f.do(creator, http.MethodPost, tptAccountsPath, body, tok, "")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
}

// ttcBindCert binds an admin certificate (with the root-scope marker when rootMarker) to
// the stored account username and returns it.
func (f *tptServer) ttcBindCert(t *testing.T, username string, serial int64, rootMarker bool) *x509.Certificate {
	t.Helper()
	peer := makeAdminCertWithAttrs(t, serial, username, rootMarker)
	ctx := context.Background()
	acct, err := f.srv.loadAccountFromStore(ctx, username, "")
	require.NoError(t, err)
	acct.CertBindings = append(acct.CertBindings, CertBinding{Serial: peer.SerialNumber.String(), BoundAt: time.Now().UTC()})
	require.NoError(t, f.srv.persistAccount(ctx, acct, "test"))
	dropAccountCache(f.srv)
	return peer
}

// ttcApproveBody is an approval of the lodged request lodged, bound to accountID.
func ttcApproveBody(t *testing.T, lodged LodgeCredentialRequestResponse, accountID string, rootMarker bool) string {
	t.Helper()
	raw, err := json.Marshal(ApproveCredentialRequestBody{
		Fingerprint: lodged.PublicKeyFingerprint, AccountID: accountID, GrantRootScopeMarker: rootMarker,
	})
	require.NoError(t, err)
	return string(raw)
}

// ttcRequestStatus is the stored status of credential request id.
func (f *tptServer) ttcRequestStatus(t *testing.T, id string) string {
	t.Helper()
	rec, err := f.srv.getPendingCredentialRequestByID(context.Background(), id)
	require.NoError(t, err)
	require.NotNil(t, rec)
	return rec.Status
}

// A tenant account holding credential-request:approve, authenticated by an admin
// certificate that carries the root-scope marker, taps to approve a request with
// grant_root_scope_marker: it is refused 403 MARKER_NOT_GRANTABLE and the request stays
// pending. A root-scope account with a root-scope-marker certificate still grants it.
func TestTenantTapConfinement_RootScopeMarkerNeedsRootScopeAccount(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	tenantAcct := f.tptAdd(t, "ttc-approver", tptTenantA, "credential-request:approve")
	tenant := ttcMTLS(tenantAcct, f.ttcBindCert(t, "ttc-approver", 76001, true))
	target := createApprovalTestAccount(t, f.srv, "ttc-marker-target", tptTenantA)

	lodged := lodgeTestCredentialRequest(t, f.srv, tptTenantA)
	path := "/api/v1/credential-requests/" + lodged.RequestID + "/approve"
	rec := f.ttcTapped(t, tenant, http.MethodPost, path, ttcApproveBody(t, lodged, target.ID, true), "credential-request:approve")
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "MARKER_NOT_GRANTABLE", tptReason(t, rec))
	assert.Equal(t, credentialRequestStatusPending, f.ttcRequestStatus(t, lodged.RequestID))

	rootAcct := f.ttcRoot(t, "ttc-approver-root")
	root := ttcMTLS(rootAcct, f.ttcBindCert(t, "ttc-approver-root", 76002, true))
	rootTarget := createApprovalTestAccount(t, f.srv, "ttc-marker-root-target", testRootTenantID)
	rootLodged := lodgeTestCredentialRequest(t, f.srv, testRootTenantID)
	rootPath := "/api/v1/credential-requests/" + rootLodged.RequestID + "/approve"
	rec = f.ttcTapped(t, root, http.MethodPost, rootPath, ttcApproveBody(t, rootLodged, rootTarget.ID, true), "credential-request:approve")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, []string{credentialMarkerRootScope}, decodeApproveResponse(t, rec).GrantedMarkers)
}

// A tenant account holding credential-request:approve taps to bind a lodged request to a
// broader account of its own tenant: refused 403 PERMISSION_ESCALATION and the request
// stays pending. Binding to an account within its breadth is still approved, and a root
// caller still binds to a broad account.
func TestTenantTapConfinement_CredentialRequestBindingHasCeiling(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	tenant := ttcCookie(f.tptAdd(t, "ttc-binder", tptTenantA, "credential-request:approve"))
	broad := createApprovalTestAccount(t, f.srv, "ttc-bind-broad", tptTenantA)
	f.ttcSetPermissions(t, "ttc-bind-broad", ttcBroadPerms...)
	narrow := createApprovalTestAccount(t, f.srv, "ttc-bind-narrow", tptTenantA)

	lodged := lodgeTestCredentialRequest(t, f.srv, tptTenantA)
	path := "/api/v1/credential-requests/" + lodged.RequestID + "/approve"
	rec := f.ttcTapped(t, tenant, http.MethodPost, path, ttcApproveBody(t, lodged, broad.ID, false), "credential-request:approve")
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, errCodePermissionEscalation, tptReason(t, rec))
	assert.Equal(t, credentialRequestStatusPending, f.ttcRequestStatus(t, lodged.RequestID))

	rec = f.ttcTapped(t, tenant, http.MethodPost, path, ttcApproveBody(t, lodged, narrow.ID, false), "credential-request:approve")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, narrow.ID, decodeApproveResponse(t, rec).AccountID)

	root := ttcCookie(f.ttcRoot(t, "ttc-binder-root"))
	rootBroad := createApprovalTestAccount(t, f.srv, "ttc-bind-root-broad", testRootTenantID)
	f.ttcSetPermissions(t, "ttc-bind-root-broad", ttcBroadPerms...)
	rootLodged := lodgeTestCredentialRequest(t, f.srv, testRootTenantID)
	rootPath := "/api/v1/credential-requests/" + rootLodged.RequestID + "/approve"
	rec = f.ttcTapped(t, root, http.MethodPost, rootPath, ttcApproveBody(t, rootLodged, rootBroad.ID, false), "credential-request:approve")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, rootBroad.ID, decodeApproveResponse(t, rec).AccountID)
}

// ttcSetPermissions sets the stored permissions of username.
func (f *tptServer) ttcSetPermissions(t *testing.T, username string, perms ...string) {
	t.Helper()
	ctx := context.Background()
	acct, err := f.srv.loadAccountFromStore(ctx, username, "")
	require.NoError(t, err)
	acct.Permissions = perms
	require.NoError(t, f.srv.persistAccount(ctx, acct, "test"))
	dropAccountCache(f.srv)
}

// ttcBindings are the stored certificate serials of username.
func (f *tptServer) ttcBindings(t *testing.T, username string) []string {
	t.Helper()
	acct := f.tptStored(t, username)
	require.NotNil(t, acct)
	serials := make([]string, 0, len(acct.CertBindings))
	for _, b := range acct.CertBindings {
		serials = append(serials, b.Serial)
	}
	return serials
}

// A tenant account holding cert-binding:bind and cert-binding:rotate taps to bind a
// certificate to, and to rotate the certificate of, a broader account of its own tenant:
// both are refused 403 PERMISSION_ESCALATION and the account's bindings are unchanged.
// Binding to an account within its breadth still succeeds, as does a root caller binding
// to a broad account.
func TestTenantTapConfinement_CertBindingHasCeiling(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	tenant := ttcCookie(f.tptAdd(t, "ttc-certs", tptTenantA, "cert-binding:bind", "cert-binding:rotate"))
	f.ttcAccount(t, "ttc-certs-broad", tptTenantA, ttcBroadPerms...)
	f.ttcBindCert(t, "ttc-certs-broad", 77001, false)
	before := f.ttcBindings(t, "ttc-certs-broad")
	require.Len(t, before, 1)
	f.ttcAccount(t, "ttc-certs-narrow", tptTenantA)

	rec := f.ttcTapped(t, tenant, http.MethodPost, "/api/v1/accounts/ttc-certs-broad/certs/bind", `{"serial":"ABC123"}`, "cert-binding:bind")
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, errCodePermissionEscalation, tptReason(t, rec))

	rotatePath := "/api/v1/accounts/ttc-certs-broad/certs/rotate/" + before[0]
	rec = f.ttcTapped(t, tenant, http.MethodPost, rotatePath, `{"serial":"ABC124"}`, "cert-binding:rotate")
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, errCodePermissionEscalation, tptReason(t, rec))
	assert.Equal(t, before, f.ttcBindings(t, "ttc-certs-broad"), "the broader account's bindings are unchanged")

	rec = f.ttcTapped(t, tenant, http.MethodPost, "/api/v1/accounts/ttc-certs-narrow/certs/bind", `{"serial":"ABC125"}`, "cert-binding:bind")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Equal(t, []string{"ABC125"}, f.ttcBindings(t, "ttc-certs-narrow"))

	root := ttcCookie(f.ttcRoot(t, "ttc-certs-root"))
	f.ttcAccount(t, "ttc-certs-root-broad", testRootTenantID, ttcBroadPerms...)
	rec = f.ttcTapped(t, root, http.MethodPost, "/api/v1/accounts/ttc-certs-root-broad/certs/bind", `{"serial":"ABC126"}`, "cert-binding:bind")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	assert.Equal(t, []string{"ABC126"}, f.ttcBindings(t, "ttc-certs-root-broad"))
}
