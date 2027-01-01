// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// A tenant-scoped account that signs in with a passkey completes the presence tap and
// the step-up for the actions its own permissions allow, in its own tenant. The tap adds
// no permission: the guarded route still needs its own permission, the presence token is
// single-use and bound to the principal and the exact request, and the tenant boundary
// is unchanged.
//
// Everything runs through the server's real router and middleware chain: a real passkey
// login (an injected zero-AAGUID credential, a hardware key, signed with a key generated
// at test time), the cookie session and its CSRF token, the presence and elevate
// ceremonies and the guarded routes.

package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

const (
	tptAccountsPath = "/api/v1/accounts"
	tptGrantsPath   = "/api/v1/automation/grants"
	tptTenantA      = "msp-a"
	tptTenantB      = "msp-b"
)

// tptServer is a server with the tenant tree, the relying party, a web session manager
// and an automation grant store.
type tptServer struct {
	srv     *Server
	counter uint32
}

// tptAccount is an account that holds one hardware passkey and has signed in with it.
type tptAccount struct {
	username string
	id       string
	tenant   string
	key      *ecdsa.PrivateKey
	credID   []byte
	session  string // web session cookie value
	csrf     string // session-bound CSRF token
}

func tptNewServer(t *testing.T) *tptServer {
	t.Helper()
	srv := setupTestServer(t)
	seedTenantTree(t, srv)
	wa, err := NewWebAuthnFromConfig(tvRPID, tvRPID, []string{tvOrigin})
	require.NoError(t, err)
	srv.SetWebAuthn(wa)

	webCfg := session.Config{IdleTimeout: 60 * time.Minute, AbsoluteTimeout: 12 * time.Hour, GraceWindow: 30 * time.Second}
	webStore := session.NewMemStore(webCfg, time.Now)
	t.Cleanup(webStore.Close)
	srv.SetWebSessionManager(session.NewManager(webCfg, webStore, time.Now))

	sm := pkgtesting.SetupTestStorage(t)
	grants, err := NewAutomationGrantStore(sm.GetConfigStore(), srv.secretStore)
	require.NoError(t, err)
	srv.SetAutomationGrantStore(grants)
	return &tptServer{srv: srv}
}

// tptAdd creates an account in tenant holding perms (as a root administrator does),
// gives it one zero-AAGUID passkey and signs it in through the router.
func (f *tptServer) tptAdd(t *testing.T, username, tenant string, perms ...string) *tptAccount {
	t.Helper()
	rec := postAccount(t, f.srv, testAdminPrincipal(), AccountRequest{Username: username, TenantID: tenant, Permissions: perms})
	require.Equal(t, http.StatusCreated, rec.Code, "create account: %s", rec.Body.String())

	ctx := context.Background()
	acct, err := f.srv.loadAccountFromStore(ctx, username, "")
	require.NoError(t, err)
	require.NotNil(t, acct)
	key, pub := webauthntest.NewKey(t)
	credID := []byte("tpt-cred-" + username)
	acct.Credentials = append(acct.Credentials, WebAuthnCredential{
		ID: credID, PublicKey: pub, Label: "hardware", RegisteredAt: time.Now(), AAGUID: make([]byte, 16),
	})
	require.NoError(t, f.srv.persistAccount(ctx, acct, "test"))
	dropAccountCache(f.srv)

	a := &tptAccount{username: username, id: acct.ID, tenant: tenant, key: key, credID: credID}
	f.tptLogin(t, a)
	return a
}

// assertion signs challenge with a's passkey; the sign count always advances.
func (f *tptServer) assertion(t *testing.T, a *tptAccount, challenge string, opts ...webauthntest.Option) *bytes.Reader {
	t.Helper()
	f.counter++
	opts = append([]webauthntest.Option{webauthntest.WithSignCount(f.counter)}, opts...)
	return webauthntest.Assert(t, a.key, a.credID, tvRPID, tvOrigin, challenge, opts...).Reader()
}

// tptLogin runs a discoverable passkey login through the router and keeps the session
// and CSRF cookies it sets.
func (f *tptServer) tptLogin(t *testing.T, a *tptAccount) {
	t.Helper()
	const pre = "pre-session-csrf"
	beginReq := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/begin", nil)
	beginReq.AddCookie(&http.Cookie{Name: cookieCSRFPre, Value: pre})
	beginReq.Header.Set(headerCSRFToken, pre)
	begin := httptest.NewRecorder()
	f.srv.router.ServeHTTP(begin, beginReq)
	require.Equal(t, http.StatusOK, begin.Code, begin.Body.String())
	var ceremony *http.Cookie
	for _, c := range begin.Result().Cookies() {
		if c.Name == cookiePasskeyCeremony {
			ceremony = c
		}
	}
	require.NotNil(t, ceremony)

	body := f.assertion(t, a, publicKeyChallenge(t, begin), webauthntest.WithUserHandle([]byte(a.id)))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/finish", body)
	req.AddCookie(ceremony)
	rec := httptest.NewRecorder()
	f.srv.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, "passkey login: %s", rec.Body.String())
	for _, c := range rec.Result().Cookies() {
		switch c.Name {
		case cookieWebSession:
			a.session = c.Value
		case cookieCSRFSession:
			a.csrf = c.Value
		}
	}
	require.NotEmpty(t, a.session)
	require.NotEmpty(t, a.csrf)
}

// request builds one request as a: its session cookie, the CSRF cookie and header, an
// optional JSON body, an optional presence token and an optional source address.
func (*tptServer) request(a *tptAccount, method, path string, body io.Reader, presenceToken, remoteAddr string) *http.Request {
	req := httptest.NewRequest(method, path, body)
	req.AddCookie(&http.Cookie{Name: cookieWebSession, Value: a.session})
	req.AddCookie(&http.Cookie{Name: cookieCSRFSession, Value: a.csrf})
	req.Header.Set(headerCSRFToken, a.csrf)
	if presenceToken != "" {
		req.Header.Set(presenceTokenHeader, presenceToken)
	}
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	return req
}

// serve sends req through the real router.
func (f *tptServer) serve(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	f.srv.router.ServeHTTP(rec, req)
	return rec
}

// do sends one request through the real router as a, with its session cookie and CSRF
// token, an optional presence token and an optional source address.
func (f *tptServer) do(a *tptAccount, method, path, body, presenceToken, remoteAddr string) *httptest.ResponseRecorder {
	req := f.request(a, method, path, bytes.NewReader([]byte(body)), presenceToken, remoteAddr)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return f.serve(req)
}

// presenceBinding is the action binding of exactly one request.
func tptBinding(method, path, body, permissionID string) presenceActionBinding {
	sum := sha256.Sum256([]byte(body))
	return presenceActionBinding{Method: method, Path: path, BodyHash: hex.EncodeToString(sum[:]), PermissionID: permissionID}
}

// tap runs presence begin and finish through the router for the binding and returns
// both responses (finish is nil when begin was refused).
func (f *tptServer) tap(t *testing.T, a *tptAccount, action presenceActionBinding) (begin, finish *httptest.ResponseRecorder) {
	t.Helper()
	raw, err := json.Marshal(action)
	require.NoError(t, err)
	begin = f.do(a, http.MethodPost, "/api/v1/webauthn/presence/begin", string(raw), "", "")
	if begin.Code != http.StatusOK {
		return begin, nil
	}
	finish = f.serve(f.request(a, http.MethodPost, "/api/v1/webauthn/presence/finish",
		f.assertion(t, a, publicKeyChallenge(t, begin)), "", ""))
	return begin, finish
}

// token returns the presence token a successful tap minted for the request.
func (f *tptServer) token(t *testing.T, a *tptAccount, method, path, body, permissionID string) string {
	t.Helper()
	begin, finish := f.tap(t, a, tptBinding(method, path, body, permissionID))
	require.Equal(t, http.StatusOK, begin.Code, "presence begin: %s", begin.Body.String())
	require.NotNil(t, finish)
	require.Equal(t, http.StatusOK, finish.Code, "presence finish: %s", finish.Body.String())
	var resp struct {
		Data map[string]interface{} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(finish.Body.Bytes(), &resp))
	tok, _ := resp.Data["presence_token"].(string)
	require.NotEmpty(t, tok, "the ceremony returns a presence token")
	return tok
}

// tptReason is the error code of a refusal: the presence challenge carries it in
// "error", every other refusal in error.code.
func tptReason(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw), rec.Body.String())
	var s string
	if err := json.Unmarshal(raw["error"], &s); err == nil {
		return s
	}
	return errCode(t, rec.Body.Bytes())
}

func tptAccountBody(username, tenant string) string {
	raw, _ := json.Marshal(AccountRequest{Username: username, TenantID: tenant})
	return string(raw)
}

// tptStored loads a stored account, nil when it does not exist.
func (f *tptServer) tptStored(t *testing.T, username string) *account {
	t.Helper()
	acct, err := f.srv.loadAccountFromStore(context.Background(), username, "")
	require.NoError(t, err)
	return acct
}

// An msp-a account holding only account:create, signed in with its passkey, is asked
// for the presence tap (401 challenge), completes the ceremony bound to that exact
// request through the router (presence begin answers 200, not 403) and creates an
// account in msp-a with the token. account:create is the only permission the create
// route needs: the handler reads no other record through a permission check.
func TestTenantPasskeyTap_AccountCreateWithTap(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	creator := f.tptAdd(t, "tpt-creator", tptTenantA, "account:create")
	body := tptAccountBody("tpt-new-user", tptTenantA)

	challenge := f.do(creator, http.MethodPost, tptAccountsPath, body, "", "")
	require.Equal(t, http.StatusUnauthorized, challenge.Code, challenge.Body.String())
	assert.Contains(t, challenge.Header().Get("WWW-Authenticate"), `presence="required"`)
	assert.Contains(t, challenge.Header().Get("WWW-Authenticate"), `permission="account:create"`)
	require.Nil(t, f.tptStored(t, "tpt-new-user"))

	begin, finish := f.tap(t, creator, tptBinding(http.MethodPost, tptAccountsPath, body, "account:create"))
	require.Equal(t, http.StatusOK, begin.Code, "presence begin for a tenant account: %s", begin.Body.String())
	require.NotNil(t, finish)
	require.Equal(t, http.StatusOK, finish.Code, finish.Body.String())
	tok := f.token(t, creator, http.MethodPost, tptAccountsPath, body, "account:create")

	rec := f.do(creator, http.MethodPost, tptAccountsPath, body, tok, "")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	created := f.tptStored(t, "tpt-new-user")
	require.NotNil(t, created)
	assert.Equal(t, tptTenantA, created.TenantID)
}

// The same journey for automation-grant:create: an msp-a account holding that one
// permission creates an automation grant in its own tenant with a tap. The grant's
// tenant is the caller's own when the body names none.
func TestTenantPasskeyTap_AutomationGrantCreateWithTap(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	creator := f.tptAdd(t, "tpt-grant-creator", tptTenantA, "automation-grant:create", "automation-grant:read")
	body := `{"name":"tpt-grant"}`

	challenge := f.do(creator, http.MethodPost, tptGrantsPath, body, "", "")
	require.Equal(t, http.StatusUnauthorized, challenge.Code, challenge.Body.String())
	assert.Contains(t, challenge.Header().Get("WWW-Authenticate"), `permission="automation-grant:create"`)

	tok := f.token(t, creator, http.MethodPost, tptGrantsPath, body, "automation-grant:create")
	rec := f.do(creator, http.MethodPost, tptGrantsPath, body, tok, "")
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	var resp struct {
		Data struct {
			Grant struct {
				TenantID string `json:"tenant_id"`
				Name     string `json:"name"`
			} `json:"grant"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, tptTenantA, resp.Data.Grant.TenantID)
	assert.Equal(t, "tpt-grant", resp.Data.Grant.Name)

	list := f.do(creator, http.MethodGet, tptGrantsPath, "", "", "")
	require.Equal(t, http.StatusOK, list.Code, list.Body.String())
	assert.Contains(t, list.Body.String(), "tpt-grant")
}

// A tenant account whose web session sits at AssuranceBasic (its source address changed
// since sign-in) completes the step-up begin and finish through the router and the
// session is then Strong, in the response and in the session manager.
func TestTenantPasskeyTap_StepUpElevatesTenantSession(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	user := f.tptAdd(t, "tpt-stepup", tptTenantA, "account:create")
	const elsewhere = "198.51.100.9:4444"

	begin := f.do(user, http.MethodPost, "/api/v1/webauthn/elevate/begin", "", "", elsewhere)
	require.Equal(t, http.StatusOK, begin.Code, "elevate begin for a tenant account: %s", begin.Body.String())

	list, err := f.srv.webSessionManager.List(context.Background())
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, session.AssuranceBasic, list[0].Assurance, "the source address change downgraded the session")

	rec := f.serve(f.request(user, http.MethodPost, "/api/v1/webauthn/elevate/finish",
		f.assertion(t, user, publicKeyChallenge(t, begin)), "", elsewhere))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var resp struct {
		Data StepUpElevateFinishResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, "strong", resp.Data.Assurance)

	list, err = f.srv.webSessionManager.List(context.Background())
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, session.AssuranceStrong, list[0].Assurance)
}

// A tap adds no permission: an msp-a account without account:create completes a presence
// ceremony bound to POST /api/v1/accounts (the ceremony itself succeeds), and the request
// with that valid token is refused 403 INSUFFICIENT_PERMISSIONS. Nothing is created.
func TestTenantPasskeyTap_TapAddsNoPermission(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	user := f.tptAdd(t, "tpt-no-create", tptTenantA, "account:list")
	body := tptAccountBody("tpt-forbidden", tptTenantA)

	tok := f.token(t, user, http.MethodPost, tptAccountsPath, body, "account:create")
	rec := f.do(user, http.MethodPost, tptAccountsPath, body, tok, "")
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "INSUFFICIENT_PERMISSIONS", tptReason(t, rec))
	assert.Nil(t, f.tptStored(t, "tpt-forbidden"))
}

// A presence token works once: the same request sent again with the same token is
// refused 401 presence_token_invalid and no second account is created.
func TestTenantPasskeyTap_TokenWorksOnce(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	creator := f.tptAdd(t, "tpt-once", tptTenantA, "account:create")
	body := tptAccountBody("tpt-once-user", tptTenantA)
	tok := f.token(t, creator, http.MethodPost, tptAccountsPath, body, "account:create")

	first := f.do(creator, http.MethodPost, tptAccountsPath, body, tok, "")
	require.Equal(t, http.StatusCreated, first.Code, first.Body.String())

	// The same request with the spent token is refused.
	second := f.do(creator, http.MethodPost, tptAccountsPath, body, tok, "")
	require.Equal(t, http.StatusUnauthorized, second.Code, second.Body.String())
	assert.Equal(t, "presence_token_invalid", tptReason(t, second))

	// A different username with the same token cannot slip through either: the token is
	// spent, and it was bound to the first body.
	other := tptAccountBody("tpt-once-second", tptTenantA)
	third := f.do(creator, http.MethodPost, tptAccountsPath, other, tok, "")
	require.Equal(t, http.StatusUnauthorized, third.Code, third.Body.String())
	assert.Nil(t, f.tptStored(t, "tpt-once-second"), "no second account is created")
}

// A token bound to one request is refused for a different body and for a different
// path (presence_token_action_mismatch), and nothing is created.
func TestTenantPasskeyTap_TokenBoundToRequest(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	creator := f.tptAdd(t, "tpt-bound", tptTenantA, "account:create", "automation-grant:create")
	body := tptAccountBody("tpt-bound-user", tptTenantA)

	t.Run("different body", func(t *testing.T) {
		tok := f.token(t, creator, http.MethodPost, tptAccountsPath, body, "account:create")
		rec := f.do(creator, http.MethodPost, tptAccountsPath, tptAccountBody("tpt-bound-other", tptTenantA), tok, "")
		require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		assert.Equal(t, "presence_token_action_mismatch", tptReason(t, rec))
		assert.Nil(t, f.tptStored(t, "tpt-bound-other"))
	})

	t.Run("different path", func(t *testing.T) {
		grantBody := `{"name":"tpt-bound-grant"}`
		tok := f.token(t, creator, http.MethodPost, tptAccountsPath, grantBody, "account:create")
		rec := f.do(creator, http.MethodPost, tptGrantsPath, grantBody, tok, "")
		require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		assert.Equal(t, "presence_token_action_mismatch", tptReason(t, rec))
		list := f.do(creator, http.MethodGet, tptGrantsPath, "", "", "")
		assert.NotContains(t, list.Body.String(), "tpt-bound-grant")
	})
}

// A token minted by msp-a account X is refused when sent by msp-a account Y that also
// holds account:create (presence_token_principal_mismatch), and refused when sent by an
// account of the other tenant. Nothing is created.
func TestTenantPasskeyTap_TokenBoundToPrincipal(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	x := f.tptAdd(t, "tpt-x", tptTenantA, "account:create")
	y := f.tptAdd(t, "tpt-y", tptTenantA, "account:create")
	other := f.tptAdd(t, "tpt-other-tenant", tptTenantB, "account:create")
	body := tptAccountBody("tpt-stolen-user", tptTenantA)

	t.Run("same tenant", func(t *testing.T) {
		tok := f.token(t, x, http.MethodPost, tptAccountsPath, body, "account:create")
		rec := f.do(y, http.MethodPost, tptAccountsPath, body, tok, "")
		require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		assert.Equal(t, "presence_token_principal_mismatch", tptReason(t, rec))
		assert.Nil(t, f.tptStored(t, "tpt-stolen-user"))
	})

	t.Run("other tenant", func(t *testing.T) {
		tok := f.token(t, x, http.MethodPost, tptAccountsPath, body, "account:create")
		rec := f.do(other, http.MethodPost, tptAccountsPath, body, tok, "")
		require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		assert.Equal(t, "presence_token_principal_mismatch", tptReason(t, rec))
		assert.Nil(t, f.tptStored(t, "tpt-stolen-user"))
	})
}

// The tenant boundary is unchanged by the tap: an msp-a account holding account:create
// can complete the ceremony for a request that creates an account in the sibling tenant
// msp-b, but the request is refused 403 and nothing is created there.
func TestTenantPasskeyTap_CannotActOutsideOwnTenant(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	creator := f.tptAdd(t, "tpt-boundary", tptTenantA, "account:create")
	body := tptAccountBody("tpt-foreign-user", tptTenantB)

	tok := f.token(t, creator, http.MethodPost, tptAccountsPath, body, "account:create")
	rec := f.do(creator, http.MethodPost, tptAccountsPath, body, tok, "")
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "FORBIDDEN", errCode(t, rec.Body.Bytes()), rec.Body.String())
	assert.Nil(t, f.tptStored(t, "tpt-foreign-user"), "nothing is created in the other tenant")
}

// A stolen tenant session without the passkey cannot finish a tap: presence finish with an
// assertion for the account's own credential ID signed by a different key is refused
// (400 WEBAUTHN_VERIFY_ERROR), no token is minted, and the guarded request without a
// token still gets the 401 presence challenge. Nothing is created.
func TestTenantPasskeyTap_StolenSessionWithoutPasskeyCannotTap(t *testing.T) {
	t.Parallel()
	f := tptNewServer(t)
	victim := f.tptAdd(t, "tpt-stolen-session", tptTenantA, "account:create")
	body := tptAccountBody("tpt-stolen-session-user", tptTenantA)

	raw, err := json.Marshal(tptBinding(http.MethodPost, tptAccountsPath, body, "account:create"))
	require.NoError(t, err)
	begin := f.do(victim, http.MethodPost, "/api/v1/webauthn/presence/begin", string(raw), "", "")
	require.Equal(t, http.StatusOK, begin.Code, begin.Body.String())

	attackerKey, _ := webauthntest.NewKey(t)
	f.counter++
	forged := webauthntest.Assert(t, attackerKey, victim.credID, tvRPID, tvOrigin,
		publicKeyChallenge(t, begin), webauthntest.WithSignCount(f.counter)).Reader()
	finish := f.serve(f.request(victim, http.MethodPost, "/api/v1/webauthn/presence/finish", forged, "", ""))
	require.Equal(t, http.StatusBadRequest, finish.Code, finish.Body.String())
	assert.Equal(t, "WEBAUTHN_VERIFY_ERROR", errCode(t, finish.Body.Bytes()))
	assert.NotContains(t, finish.Body.String(), "presence_token", "no token was minted")

	rec := f.do(victim, http.MethodPost, tptAccountsPath, body, "", "")
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `presence="required"`)
	assert.Nil(t, f.tptStored(t, "tpt-stolen-session-user"))
}
