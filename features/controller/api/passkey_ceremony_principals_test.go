// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Epic #6576: a tenant-scoped account that signs in with a passkey holds the two passkey
// ceremony permissions (webauthn:assert-presence, webauthn:elevate) in its own tenant, and
// no other principal does. These tests prove who holds them (hasPermission), that no
// machine principal reaches a ceremony through the real router, that the two IDs cannot be
// granted anywhere, and that the software-authenticator policy still decides which
// credentials a tenant account may tap with.
//
// Every component is real: the server, its stores, the router, the WebAuthn relying party.
// Certificates and credential keys are generated at test time.

package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

var pcpCeremonyIDs = []string{"webauthn:assert-presence", "webauthn:elevate"}

// pcpCeremonyPaths are the begin routes the two ceremony permissions guard.
var pcpCeremonyPaths = []struct{ name, path, body, perm string }{
	{"presence/begin", "/api/v1/webauthn/presence/begin",
		`{"method":"POST","path":"/api/v1/x","body_hash":"` + emptyBodyHashHex + `","permission_id":"module:approve"}`, "webauthn:assert-presence"},
	{"elevate/begin", "/api/v1/webauthn/elevate/begin", "", "webauthn:elevate"},
}

// TestPasskeyCeremonyPrincipals_HasPermissionTable proves which principal shapes hold the two
// ceremony permissions: a passkey account principal on a person channel (web cookie, cfg
// bearer, bound admin certificate) at Basic or above, and the implicit admin and root agent as
// before. A Permissions slice that lists the IDs grants nothing to an API key, an automation
// grant or a relay principal; an account-bound principal with an unknown channel or machine
// assurance, a zero Principal and nil hold nothing. The account principal gains no other
// permission from this.
func TestPasskeyCeremonyPrincipals_HasPermissionTable(t *testing.T) {
	s := setupTestServer(t)
	require.NotEmpty(t, s.rootTenantID(context.Background()), "the test server resolves its root tenant")
	listed := append([]string(nil), pcpCeremonyIDs...)

	account := func(ch AuthChannel, lvl session.AssuranceLevel) *Principal {
		return &Principal{Channel: ch, ID: "acct-1", TenantID: "msp-a", AccountBound: true, Assurance: lvl}
	}
	cases := []struct {
		name string
		p    *Principal
		want bool
	}{
		{"tenant web-cookie account", account(AuthChannelWebCookie, session.AssuranceBasic), true},
		{"tenant web-cookie account, strong", account(AuthChannelWebCookie, session.AssuranceStrong), true},
		{"tenant cfg-bearer account", account(AuthChannelCfgBearer, session.AssuranceBasic), true},
		{"tenant mTLS bound account", account(AuthChannelMTLS, session.AssuranceStrong), true},
		{"root implicit admin", &Principal{Channel: AuthChannelMTLS, ID: "root", ImplicitAdmin: true, Assurance: session.AssuranceBasic}, true},
		{"root agent", &Principal{Channel: AuthChannelCfgBearer, ID: "agent", AccountBound: true, RootAgent: true, Assurance: session.AssuranceStrong}, true},
		{"api key listing both", &Principal{Channel: AuthChannelAPIKey, ID: "key", Permissions: listed, Assurance: session.AssuranceMachine}, false},
		{"api key listing both at strong", &Principal{Channel: AuthChannelAPIKey, ID: "key", Permissions: listed, Assurance: session.AssuranceStrong}, false},
		{"rollout credential listing both", &Principal{Channel: AuthChannelAPIKey, ID: "key", CredentialKind: credentialKindRollout, Permissions: listed, Assurance: session.AssuranceMachine}, false},
		{"automation grant listing both", &Principal{Channel: AuthChannelAutomationGrant, ID: "grant", Permissions: listed, Assurance: session.AssuranceMachine}, false},
		{"relay listing both", &Principal{Channel: AuthChannelRelay, ID: "relay", Permissions: listed, Assurance: session.AssuranceMachine}, false},
		{"account-bound relay", &Principal{Channel: AuthChannelRelay, ID: "relay", AccountBound: true, Assurance: session.AssuranceStrong}, false},
		{"account-bound, unknown channel", account(AuthChannelUnknown, session.AssuranceStrong), false},
		{"account-bound, machine assurance", account(AuthChannelWebCookie, session.AssuranceMachine), false},
		{"account-bound api-key channel", account(AuthChannelAPIKey, session.AssuranceStrong), false},
		{"account-bound automation channel", account(AuthChannelAutomationGrant, session.AssuranceStrong), false},
		{"channel set, not account-bound", &Principal{Channel: AuthChannelWebCookie, ID: "x", Assurance: session.AssuranceStrong, Permissions: listed}, false},
		{"root-tenant member account (not root scope)", &Principal{Channel: AuthChannelWebCookie, ID: "member", TenantID: s.rootTenantID(context.Background()), AccountBound: true, Assurance: session.AssuranceStrong}, false},
		{"tenant account with no tenant", &Principal{Channel: AuthChannelWebCookie, ID: "nobody", AccountBound: true, Assurance: session.AssuranceStrong}, false},
		{"global-scope account that is not implicit admin", &Principal{Channel: AuthChannelWebCookie, ID: "g", TenantID: "msp-a", GlobalScope: true, AccountBound: true, Assurance: session.AssuranceStrong}, false},
		{"zero principal", &Principal{}, false},
		{"nil principal", nil, false},
	}
	for _, tc := range cases {
		for _, id := range pcpCeremonyIDs {
			t.Run(tc.name+"/"+id, func(t *testing.T) {
				assert.Equal(t, tc.want, s.hasPermission(tc.p, id))
			})
		}
	}

	t.Run("a passkey account gains no other permission", func(t *testing.T) {
		p := account(AuthChannelWebCookie, session.AssuranceStrong)
		for _, id := range []string{"account:create", "account:update", "api-key:create", "module:approve", "steward:list"} {
			assert.False(t, s.hasPermission(p, id), id)
		}
		p.Permissions = []string{"steward:list"}
		assert.True(t, s.hasPermission(p, "steward:list"))
		assert.False(t, s.hasPermission(p, "account:create"))
	})

	t.Run("the ceremony IDs are not grantable", func(t *testing.T) {
		for _, id := range pcpCeremonyIDs {
			assert.False(t, isKnownPermission(id), id)
		}
	})
}

// pcpPendingCounts reports how many presence and step-up ceremony sessions the server holds.
func pcpPendingCounts(s *Server) (presence, elevate int) {
	s.webAuthnPresenceSessions.Range(func(_, _ any) bool { presence++; return true })
	s.webAuthnElevateSessions.Range(func(_, _ any) bool { elevate++; return true })
	return presence, elevate
}

// pcpServe sends one request through the real router and returns the recorder.
func pcpServe(s *Server, path, body string, mutate func(*http.Request)) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if mutate != nil {
		mutate(req)
	}
	rec := httptest.NewRecorder()
	s.router.ServeHTTP(rec, req)
	return rec
}

// pcpStewardCert is a client certificate as a steward holds it: generated here, no admin
// marker.
func pcpStewardCert(t *testing.T) *x509.Certificate {
	t.Helper()
	key := sharedTestRSAKey()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(70001),
		Subject:      pkix.Name{CommonName: "steward-pcp-1"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return c
}

// TestPasskeyCeremonyPrincipals_MachinePrincipalsAreRefusedAtBegin sends each machine
// principal to presence/begin and elevate/begin through the real router: an API key that
// holds account:create, a rollout credential, an automation grant credential and a steward's
// client certificate with no admin marker. The key and rollout records LIST both ceremony IDs
// (written through mintAPIKey, which the create handlers' permission check does not guard),
// so the test fails if the principal-kind rule is lifted. An automation grant record carries
// no permission list (AutomationGrant has no such field), so nothing can be listed on it.
// None reaches a handler and no ceremony session is
// stored. The automation grant is refused by its route guard (the route is outside the closed
// automation table), the closest real layer for that principal kind; a relay principal is
// built in-process by the relay handler and never authenticates on the REST router, so its
// refusal is proven by the hasPermission table test.
func TestPasskeyCeremonyPrincipals_MachinePrincipalsAreRefusedAtBegin(t *testing.T) {
	t.Parallel()
	type machine struct {
		name       string
		srv        *Server
		logs       *captureAllLogger // set when the refusal must be the permission layer's
		mutate     func(*http.Request)
		wantStatus int
		wantCode   string
	}

	apiLogs := &captureAllLogger{}
	apiSrv := setupTestServerWithLogger(t, apiLogs)
	apiKey := NewEphemeralTestKey(t, apiSrv, append([]string{"account:create"}, pcpCeremonyIDs...), "test-tenant", 5*time.Minute)

	rolloutLogs := &captureAllLogger{}
	rolloutSrv := setupTestServerWithLogger(t, rolloutLogs)
	rolloutExpiry := time.Now().Add(time.Hour)
	rolloutMinted, err := rolloutSrv.mintAPIKey(context.Background(), apiKeyMintSpec{
		Name:          "pcp-rollout",
		Permissions:   append([]string{"account:create"}, pcpCeremonyIDs...),
		TenantID:      rolloutCredTestTenant,
		ExpiresAt:     &rolloutExpiry,
		ExtraMetadata: map[string]string{metadataKeyCredentialKind: credentialKindRollout},
		ActorID:       "pcp-admin",
	})
	require.NoError(t, err)
	rolloutKey := rolloutMinted.plaintext
	require.Equal(t, credentialKindRollout, rolloutMinted.apiKey.Kind)

	for _, held := range []struct {
		srv *Server
		key string
	}{{apiSrv, apiKey}, {rolloutSrv, rolloutKey}} {
		held.srv.mu.RLock()
		entry := held.srv.keyCache[held.key]
		held.srv.mu.RUnlock()
		require.NotNil(t, entry)
		require.Subset(t, entry.Permissions, pcpCeremonyIDs, "the stored key record lists both ceremony IDs")
	}

	grants := newGrantFixture(t)
	_, grantCred := grants.newGrant(t)

	stewardSrv := setupTestServer(t)
	stewardCert := pcpStewardCert(t)
	require.False(t, cert.HasAdminMarker(stewardCert), "the steward certificate carries no admin marker")

	machines := []machine{
		{"api key listing both ceremony IDs", apiSrv, apiLogs, func(r *http.Request) { r.Header.Set("X-API-Key", apiKey) }, http.StatusForbidden, "INSUFFICIENT_PERMISSIONS"},
		{"rollout credential listing both ceremony IDs", rolloutSrv, rolloutLogs, func(r *http.Request) { r.Header.Set("X-API-Key", rolloutKey) }, http.StatusForbidden, "INSUFFICIENT_PERMISSIONS"},
		{"automation grant credential", grants.srv, nil, bearer(grantCred), http.StatusForbidden, "AUTOMATION_ROUTE_DENIED"},
		{"steward client certificate", stewardSrv, nil, func(r *http.Request) {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{stewardCert}}
		}, http.StatusUnauthorized, ""},
	}
	for _, m := range machines {
		for _, c := range pcpCeremonyPaths {
			t.Run(m.name+"/"+c.name, func(t *testing.T) {
				p0, e0 := pcpPendingCounts(m.srv)
				rec := pcpServe(m.srv, c.path, c.body, m.mutate)
				assert.Equal(t, m.wantStatus, rec.Code, rec.Body.String())
				if m.wantCode != "" {
					assert.Equal(t, m.wantCode, errCode(t, rec.Body.Bytes()))
				}
				assert.NotContains(t, rec.Body.String(), "publicKey", "no WebAuthn challenge was issued")
				if m.logs != nil {
					// The permission layer, not the assurance floor, refused it: a key that
					// lists the ID is still not holding it.
					assert.Contains(t, m.logs.captured(), "Principal lacks required permission: "+c.perm)
				}
				p1, e1 := pcpPendingCounts(m.srv)
				assert.Equal(t, p0, p1, "no presence session was stored")
				assert.Equal(t, e0, e1, "no step-up session was stored")
			})
		}
	}
}

// TestPasskeyCeremonyPrincipals_NoGrantPathForTheCeremonyIDs proves a root administrator
// cannot give either ceremony ID to an API key, an account (create and update) or an
// automation grant: each is refused and nothing is stored.
func TestPasskeyCeremonyPrincipals_NoGrantPathForTheCeremonyIDs(t *testing.T) {
	t.Parallel()
	for _, id := range pcpCeremonyIDs {
		t.Run("api key/"+id, func(t *testing.T) {
			s := setupTestServer(t)
			s.mu.RLock()
			before := len(s.keyCache)
			s.mu.RUnlock()
			body := `{"name":"pcp-key","permissions":["steward:list","` + id + `"]}`
			rec := callHandleCreateAPIKeyAsPrincipal(s, []byte(body), "test-tenant",
				&Principal{ID: "pcp-admin", ImplicitAdmin: true, TenantID: "test-tenant"})
			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Equal(t, "INVALID_PERMISSION", errCode(t, rec.Body.Bytes()))
			s.mu.RLock()
			after := len(s.keyCache)
			s.mu.RUnlock()
			assert.Equal(t, before, after, "no key was stored")
			assert.NotContains(t, rec.Body.String(), "cfgms_", "no key material in the refusal")
		})

		t.Run("account create/"+id, func(t *testing.T) {
			s := setupTestServer(t)
			seedTenantTree(t, s)
			rec := postAccount(t, s, testAdminPrincipal(), AccountRequest{
				Username: "pcp-create", TenantID: enfTenant, Permissions: []string{"steward:list", id},
			})
			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Equal(t, "INVALID_PERMISSION", errCode(t, rec.Body.Bytes()))
			stored, err := s.loadAccountFromStore(context.Background(), "pcp-create", "")
			require.NoError(t, err)
			assert.Nil(t, stored, "no account was stored")
		})

		t.Run("account update/"+id, func(t *testing.T) {
			s := setupTestServer(t)
			seedTenantTree(t, s)
			require.Equal(t, http.StatusCreated, postAccount(t, s, testAdminPrincipal(), AccountRequest{
				Username: "pcp-update", TenantID: enfTenant, Permissions: []string{"steward:list"},
			}).Code)
			perms := []string{"steward:list", id}
			rec := putAccount(t, s, testAdminPrincipal(), "pcp-update", AccountUpdateRequest{Permissions: &perms})
			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Equal(t, "INVALID_PERMISSION", errCode(t, rec.Body.Bytes()))
			stored, err := s.loadAccountFromStore(context.Background(), "pcp-update", "")
			require.NoError(t, err)
			require.NotNil(t, stored)
			assert.Equal(t, []string{"steward:list"}, stored.Permissions, "the permission list is untouched")
		})

		t.Run("automation grant/"+id, func(t *testing.T) {
			f := newGrantFixture(t)
			body := `{"name":"pcp-grant","permissions":["` + id + `"]}`
			req := httptest.NewRequest(http.MethodPost, "/api/v1/automation/grants", strings.NewReader(body))
			req = withPrincipal(req, testAdminPrincipal())
			rec := httptest.NewRecorder()
			f.srv.handleCreateAutomationGrant(rec, req)
			assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Equal(t, "INVALID_REQUEST", errCode(t, rec.Body.Bytes()))
			grants, err := f.store.List(context.Background(), []string{testRootTenantID, "msp-a", "test-tenant"})
			require.NoError(t, err)
			assert.Empty(t, grants, "no grant was stored")
		})
	}
}

// pcpTenantBearer issues a cfg Bearer session for the fixture's tenant account bound to its
// software credential, elevated with that credential so it carries Strong assurance.
func pcpTenantBearer(t *testing.T, f *enfFixture) string {
	t.Helper()
	ctx := context.Background()
	sess, _, err := f.server.sessionManager.IssueBound(ctx, f.accountID, cliLoginConnectionName, enfTenant, false, f.softID, nil)
	require.NoError(t, err)
	_, token, err := f.server.sessionManager.Elevate(ctx, sess.ID, f.softID, "")
	require.NoError(t, err)
	return token
}

// pcpRouterTap runs the presence ceremony through the real router with the Bearer token and
// the account's software credential. It returns the begin and the finish recorders (finish
// is nil when begin was refused) and the minted presence token, if any.
func pcpRouterTap(t *testing.T, f *enfFixture, bearerToken string) (begin, finish *httptest.ResponseRecorder, token string) {
	t.Helper()
	body, err := json.Marshal(agentModuleApproveAction)
	require.NoError(t, err)
	send := func(path string, payload *bytes.Reader) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, payload)
		req.Header.Set("Authorization", "Bearer "+bearerToken)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		f.server.router.ServeHTTP(rec, req)
		return rec
	}
	begin = send("/api/v1/webauthn/presence/begin", bytes.NewReader(body))
	if begin.Code != http.StatusOK {
		return begin, nil, ""
	}
	finish = send("/api/v1/webauthn/presence/finish", f.assertion(t, true, publicKeyChallenge(t, begin)))
	if finish.Code == http.StatusOK {
		var resp struct {
			Data map[string]interface{} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(finish.Body.Bytes(), &resp))
		token, _ = resp.Data["presence_token"].(string)
	}
	return begin, finish, token
}

// TestPasskeyCeremonyPrincipals_SoftwareAuthenticatorPolicyIsUnchanged proves a tenant
// account whose only credential is a software credential taps through the real router only
// when both switches are on (the tenant listed and the account flag set), the use is marked
// as software in the audit record and carries no root_scope, and with either switch off no
// token can be minted: the handler answers 409 NO_CREDENTIALS and the session resting on the
// credential is itself revoked on its next request.
func TestPasskeyCeremonyPrincipals_SoftwareAuthenticatorPolicyIsUnchanged(t *testing.T) {
	t.Parallel()
	t.Run("both switches on: tap succeeds and is marked", func(t *testing.T) {
		f := newEnfFixture(t, true, false)
		f.edit(t, func(a *account) { a.Permissions = nil })
		bearerToken := pcpTenantBearer(t, f)

		begin, finish, token := pcpRouterTap(t, f, bearerToken)
		require.Equal(t, http.StatusOK, begin.Code, begin.Body.String())
		require.NotNil(t, finish)
		require.Equal(t, http.StatusOK, finish.Code, finish.Body.String())
		assert.NotEmpty(t, token, "a presence token was minted")

		var success *business.AuditEntry
		for _, e := range f.markedEvents(t) {
			if e.Action == presenceAuditActionSuccess {
				success = e
			}
		}
		require.NotNil(t, success, "the tap is audited with the software-authenticator marker")
		assert.Equal(t, true, success.Details[auditKeySoftwareAuthenticator])
		assert.Equal(t, base64URLID(f.softID), success.Details[auditKeyCredentialID])
		assert.NotContains(t, success.Details, auditKeyRootScope, "a tenant account is not a root agent")
	})

	for _, mode := range []enfMode{enfFlagCleared, enfTenantRemoved} {
		t.Run(mode.name+": no tap", func(t *testing.T) {
			f := newEnfFixture(t, true, false)
			bearerToken := pcpTenantBearer(t, f)
			mode.off(t, f)

			// The handler layer: no usable credential is left on the account.
			rec := doPresenceBeginWithAction(t, f.server, f.principal(), agentModuleApproveAction)
			assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
			assert.Equal(t, "NO_CREDENTIALS", errCode(t, rec.Body.Bytes()))
			rec = doStepUpBegin(t, f.server, f.principal(), f.webSessionID(t))
			assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
			assert.Equal(t, "NO_CREDENTIALS", errCode(t, rec.Body.Bytes()))

			// The router layer: the session that rested on the credential ended with it.
			p0, e0 := pcpPendingCounts(f.server)
			begin, finish, token := pcpRouterTap(t, f, bearerToken)
			assert.Equal(t, http.StatusUnauthorized, begin.Code, begin.Body.String())
			assert.Nil(t, finish)
			assert.Empty(t, token, "no presence token can be minted")
			p1, e1 := pcpPendingCounts(f.server)
			assert.Equal(t, p0, p1, "no presence session was stored")
			assert.Equal(t, e0, e1)

			for _, e := range f.markedEvents(t) {
				assert.NotEqual(t, presenceAuditActionSuccess, e.Action, "no successful tap is recorded")
			}
		})
	}
}

// TestPasskeyCeremonyPrincipals_RootAgentKeepsItsFixedList proves the root agent still holds
// both ceremony IDs through its list, is still refused a permission outside the list, and
// that a tenant passkey account is not given the agent's list or any admin breadth.
func TestPasskeyCeremonyPrincipals_RootAgentKeepsItsFixedList(t *testing.T) {
	s := setupTestServer(t)
	agent := &Principal{
		Channel: AuthChannelCfgBearer, ID: "agent", GlobalScope: true, RootScoped: true,
		AccountBound: true, RootAgent: true, Assurance: session.AssuranceStrong,
	}
	for _, id := range pcpCeremonyIDs {
		assert.True(t, s.hasPermission(agent, id), id)
		assert.True(t, rootAgentPermissions[id], id)
	}
	for _, id := range []string{"api-key:create", "rbac:create-role", "account:set-software-authenticator"} {
		require.True(t, isKnownPermission(id), "%s is a real permission ID", id)
		assert.False(t, s.hasPermission(agent, id), id)
	}
	// A root agent's Permissions slice does not widen the list either.
	agent.Permissions = []string{"api-key:create"}
	assert.False(t, s.hasPermission(agent, "api-key:create"))

	tenant := &Principal{Channel: AuthChannelWebCookie, ID: "t", TenantID: "msp-a", AccountBound: true, Assurance: session.AssuranceStrong}
	assert.False(t, tenant.RootAgent || tenant.ImplicitAdmin)
	assert.False(t, s.hasPermission(tenant, "api-key:create"))
}

// TestPasskeyCeremonyPrincipals_BoundAdminCertificateReachesPresenceBegin proves an admin
// certificate bound to a tenant account (AuthChannelMTLS, no cookie, no CSRF) reaches the
// presence ceremony through the real router: with a passkey on the account presence/begin
// answers 200 with a challenge; without one the handler is reached and answers 409
// NO_CREDENTIALS. A 403 would mean the ceremony permission was refused to the principal.
func TestPasskeyCeremonyPrincipals_BoundAdminCertificateReachesPresenceBegin(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	action, err := json.Marshal(agentModuleApproveAction)
	require.NoError(t, err)

	bind := func(t *testing.T, username string, serial int64) *x509.Certificate {
		t.Helper()
		peer := makeAdminCertWithAttrs(t, serial, "cn-"+username, false)
		require.False(t, cert.HasRootScopeMarker(peer))
		acct, lerr := f.srv.loadAccountFromStore(context.Background(), username, "")
		require.NoError(t, lerr)
		require.NotNil(t, acct)
		acct.CertBindings = append(acct.CertBindings, CertBinding{Serial: peer.SerialNumber.String()})
		require.NoError(t, f.srv.persistAccount(context.Background(), acct, "test"))
		dropAccountCache(f.srv)
		return peer
	}
	begin := func(peer *x509.Certificate) *httptest.ResponseRecorder {
		return pcpServe(f.srv, "/api/v1/webauthn/presence/begin", string(action), func(r *http.Request) {
			r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{peer}}
		})
	}

	t.Run("with a passkey: 200 and a challenge", func(t *testing.T) {
		f.tptAdd(t, "pcp-cert-with-key", tptTenantA, "account:create")
		peer := bind(t, "pcp-cert-with-key", 70101)
		p := f.srv.extractAdminPrincipal(requestWithTLSCert(http.MethodPost, "/x", peer))
		require.NotNil(t, p)
		require.Equal(t, AuthChannelMTLS, p.Channel)
		require.True(t, p.AccountBound)
		require.Equal(t, tptTenantA, p.TenantID)

		rec := begin(peer)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "publicKey")
	})

	t.Run("without a passkey: 409 NO_CREDENTIALS from the handler", func(t *testing.T) {
		require.Equal(t, http.StatusCreated, postAccount(t, f.srv, testAdminPrincipal(), AccountRequest{
			Username: "pcp-cert-no-key", TenantID: tptTenantA, Permissions: []string{"account:create"},
		}).Code)
		peer := bind(t, "pcp-cert-no-key", 70102)
		rec := begin(peer)
		assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
		assert.Equal(t, "NO_CREDENTIALS", errCode(t, rec.Body.Bytes()))
	})
}
