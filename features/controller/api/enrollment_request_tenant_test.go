// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Epic #6825: an agent's enrollment request names the tenant (or root scope) of the
// account it is for, and the controller refuses to approve it for an account in any
// other tenant. Usernames are global, so without this an administrator of another
// tenant who saw the request could create that username in their own tenant and
// capture the agent.

package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
)

// ekWrongTenant asserts the 400 ENROLLMENT_REQUEST_WRONG_TENANT refusal, whose message
// names neither tenant.
func ekWrongTenant(t *testing.T, code int, body string, tenants ...string) {
	t.Helper()
	assert.Equal(t, http.StatusBadRequest, code, "body: %s", body)
	assert.Contains(t, body, errCodeEnrollmentRequestWrongTenant)
	for _, tenant := range tenants {
		assert.NotContains(t, body, tenant, "the refusal does not echo a tenant")
	}
}

// ekVersion1Request builds a request exactly as a previous cfg built it: the
// CFGMS-ENROLL-1. prefix and a payload with no tenant, correctly signed.
func ekVersion1Request(t *testing.T, rpID, account string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	credID := make([]byte, 32)
	_, err = rand.Read(credID)
	require.NoError(t, err)
	payload, err := json.Marshal(map[string]string{
		"rp_id":         rpID,
		"account":       account,
		"credential_id": base64.RawURLEncoding.EncodeToString(credID),
		"public_key":    base64.RawURLEncoding.EncodeToString(der),
	})
	require.NoError(t, err)
	signed := "CFGMS-ENROLL-1." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signed))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	require.NoError(t, err)
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestEnrollmentRequestTenant_Create(t *testing.T) {
	t.Parallel()
	admin := testAdminPrincipal()

	t.Run("request for the body's tenant is approved and audited with its tenant", func(t *testing.T) {
		server := ekServer(t)
		seedAccountTenants(t, server)
		text, parsed := ekRequestIn(t, ekRPID, "agent-c2", ekTenant("client-2"))
		rec := postAccount(t, server, admin, AccountRequest{Username: "agent-c2", TenantID: "client-2", EnrollmentRequest: text})
		require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, parsed.Fingerprint, ekStored(t, server, "agent-c2").ApprovedKey.Fingerprint)

		details := ekAuditDetails(t, server, "account.created")
		assert.Equal(t, "client-2", details["request_tenant_id"])
		assert.Equal(t, false, details["request_root_scope"])
	})
	t.Run("request for the caller's own tenant is approved when the body names none", func(t *testing.T) {
		server := ekServer(t)
		text, _ := ekRequestIn(t, ekRPID, "agent-own", ekTenant(testRootTenantID))
		ekApprove(t, server, "agent-own", text)
		assert.Equal(t, testRootTenantID, ekStored(t, server, "agent-own").TenantID)
	})
	t.Run("root-scope request for a root-scope account is approved", func(t *testing.T) {
		server := ekServer(t)
		text, parsed := ekRequestIn(t, ekRPID, "agent-root", ekRootScope)
		rec := postAccount(t, server, admin, AccountRequest{Username: "agent-root", RootScope: true, EnrollmentRequest: text})
		require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, parsed.Fingerprint, ekStored(t, server, "agent-root").ApprovedKey.Fingerprint)

		details := ekAuditDetails(t, server, "account.created")
		assert.Equal(t, true, details["request_root_scope"])
		assert.NotContains(t, details, "request_tenant_id")
	})
	t.Run("request for another tenant is refused and nothing is stored", func(t *testing.T) {
		server := ekServer(t)
		seedAccountTenants(t, server)
		text, _ := ekRequestIn(t, ekRPID, "agent-x", ekTenant("client-2"))
		rec := postAccount(t, server, admin, AccountRequest{Username: "agent-x", TenantID: "client-1", EnrollmentRequest: text})
		ekWrongTenant(t, rec.Code, rec.Body.String(), "client-1", "client-2")
		ekNothingStored(t, server, "agent-x")
		assert.Empty(t, auditEntriesByAction(t, server, "account.created"))
	})
	t.Run("another tenant's administrator cannot capture the request under the same username", func(t *testing.T) {
		server := ekServer(t)
		seedAccountTenants(t, server)
		text, parsed := ekRequestIn(t, ekRPID, "c2-agent", ekTenant("client-2"))
		outsider := &Principal{ID: "client1-admin", TenantID: "client-1", Assurance: session.AssuranceStrong}

		// Naming their own tenant, and leaving it to default to their own tenant.
		for _, body := range []AccountRequest{
			{Username: "c2-agent", TenantID: "client-1", EnrollmentRequest: text},
			{Username: "c2-agent", EnrollmentRequest: text},
		} {
			rec := postAccount(t, server, outsider, body)
			ekWrongTenant(t, rec.Code, rec.Body.String(), "client-1", "client-2")
			ekNothingStored(t, server, "c2-agent")
		}

		// The administrator of the tenant the request names still approves it.
		rec := postAccount(t, server, admin, AccountRequest{Username: "c2-agent", TenantID: "client-2", EnrollmentRequest: text})
		require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, parsed.Fingerprint, ekStored(t, server, "c2-agent").ApprovedKey.Fingerprint)
	})
	t.Run("root-scope request for a tenant account is refused", func(t *testing.T) {
		server := ekServer(t)
		seedAccountTenants(t, server)
		text, _ := ekRequestIn(t, ekRPID, "agent-rt", ekRootScope)
		rec := postAccount(t, server, admin, AccountRequest{Username: "agent-rt", TenantID: "msp-a", EnrollmentRequest: text})
		ekWrongTenant(t, rec.Code, rec.Body.String(), "msp-a")
		ekNothingStored(t, server, "agent-rt")
	})
	t.Run("tenant request for a root-scope account is refused", func(t *testing.T) {
		server := ekServer(t)
		text, _ := ekRequestIn(t, ekRPID, "agent-tr", ekTenant(testRootTenantID))
		rec := postAccount(t, server, admin, AccountRequest{Username: "agent-tr", RootScope: true, EnrollmentRequest: text})
		ekWrongTenant(t, rec.Code, rec.Body.String())
		ekNothingStored(t, server, "agent-tr")
	})
	t.Run("version 1 request is refused with its own code", func(t *testing.T) {
		server := ekServer(t)
		text := ekVersion1Request(t, ekRPID, "agent-v1")
		rec := postAccount(t, server, admin, AccountRequest{Username: "agent-v1", EnrollmentRequest: text})
		assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, errCodeEnrollmentRequestVersion, ekErrorCode(t, rec))
		assert.Contains(t, rec.Body.String(), "make a new request with a current cfg")
		assert.NotContains(t, rec.Body.String(), text)
		ekNothingStored(t, server, "agent-v1")
	})
}

func TestEnrollmentRequestTenant_Upsert(t *testing.T) {
	admin := testAdminPrincipal()
	server := ekServer(t)
	seedAccountTenants(t, server)
	first, _ := ekRequestIn(t, ekRPID, "agent-up", ekTenant("client-2"))
	rec := postAccount(t, server, admin, AccountRequest{Username: "agent-up", TenantID: "client-2", EnrollmentRequest: first})
	require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())

	t.Run("a request for another tenant than the retained one is refused", func(t *testing.T) {
		before := ekStored(t, server, "agent-up")
		text, _ := ekRequestIn(t, ekRPID, "agent-up", ekTenant("client-1"))
		rec := postAccount(t, server, admin, AccountRequest{Username: "agent-up", EnrollmentRequest: text})
		ekWrongTenant(t, rec.Code, rec.Body.String(), "client-1", "client-2")
		ekRequireUnchanged(t, server, "agent-up", before)
	})
	t.Run("a request for the retained tenant replaces the approval", func(t *testing.T) {
		text, parsed := ekRequestIn(t, ekRPID, "agent-up", ekTenant("client-2"))
		rec := postAccount(t, server, admin, AccountRequest{Username: "agent-up", EnrollmentRequest: text})
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, parsed.Fingerprint, ekStored(t, server, "agent-up").ApprovedKey.Fingerprint)
	})
	t.Run("a write that moves the account cannot approve a request", func(t *testing.T) {
		before := ekStored(t, server, "agent-up")
		stale, _ := ekRequestIn(t, ekRPID, "agent-up", ekTenant("client-2"))
		rec := postAccount(t, server, admin, AccountRequest{Username: "agent-up", TenantID: "client-1", EnrollmentRequest: stale})
		assert.Equal(t, http.StatusConflict, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, errCodeEnrollmentRequestScopeChange, ekErrorCode(t, rec))
		ekRequireUnchanged(t, server, "agent-up", before)

		// A request naming the destination is refused too: the move would make the
		// request's own tenant the one it is checked against, so the check could not hold.
		text, _ := ekRequestIn(t, ekRPID, "agent-up", ekTenant("client-1"))
		rec = postAccount(t, server, admin, AccountRequest{Username: "agent-up", TenantID: "client-1", EnrollmentRequest: text})
		assert.Equal(t, http.StatusConflict, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, errCodeEnrollmentRequestScopeChange, ekErrorCode(t, rec))
		for _, tenant := range []string{"client-1", "client-2"} {
			assert.NotContains(t, rec.Body.String(), tenant, "the refusal does not echo a tenant")
		}
		ekRequireUnchanged(t, server, "agent-up", before)
	})
}

func TestEnrollmentRequestTenant_Put(t *testing.T) {
	t.Parallel()
	admin := testAdminPrincipal()
	server := ekShapeServer(t)
	ekPersonAccount(t, server, "agent-put") // in msp-a

	for name, scope := range map[string]struct {
		text    string
		tenants []string
	}{
		"another tenant": {func() string { s, _ := ekRequestIn(t, aaguidRPID, "agent-put", ekTenant("client-1")); return s }(),
			[]string{"client-1", "msp-a"}},
		"root scope": {func() string { s, _ := ekRequestIn(t, aaguidRPID, "agent-put", ekRootScope); return s }(),
			[]string{"msp-a"}},
	} {
		t.Run("request for "+name+" is refused", func(t *testing.T) {
			before := ekStored(t, server, "agent-put")
			rec := putAccount(t, server, admin, "agent-put", AccountUpdateRequest{EnrollmentRequest: scope.text})
			ekWrongTenant(t, rec.Code, rec.Body.String(), scope.tenants...)
			ekRequireUnchanged(t, server, "agent-put", before)
			assert.Empty(t, auditEntriesByAction(t, server, "account.updated"))
		})
	}
	t.Run("version 1 request is refused with its own code", func(t *testing.T) {
		before := ekStored(t, server, "agent-put")
		rec := putAccount(t, server, admin, "agent-put",
			AccountUpdateRequest{EnrollmentRequest: ekVersion1Request(t, aaguidRPID, "agent-put")})
		assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, errCodeEnrollmentRequestVersion, ekErrorCode(t, rec))
		ekRequireUnchanged(t, server, "agent-put", before)
	})
	t.Run("request for the account's tenant is approved", func(t *testing.T) {
		text, parsed := ekRequestIn(t, aaguidRPID, "agent-put", ekTenant("msp-a"))
		rec := putAccount(t, server, admin, "agent-put", AccountUpdateRequest{EnrollmentRequest: text})
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, parsed.Fingerprint, ekStored(t, server, "agent-put").ApprovedKey.Fingerprint)
		details := ekAuditDetails(t, server, "account.updated")
		assert.Equal(t, "msp-a", details["request_tenant_id"])
	})
}

// The tenant check runs after the scope checks: a caller who may not touch the account
// gets the refusal it gets for any account out of its reach, never the 400 that would
// say the account's tenant differs from the request's.
func TestEnrollmentRequestTenant_OutOfScopeCallerGetsScopeRefusal(t *testing.T) {
	admin := testAdminPrincipal()
	server := ekServer(t)
	seedAccountTenants(t, server)
	text, _ := ekRequestIn(t, ekRPID, "c2-held", ekTenant("client-2"))
	rec := postAccount(t, server, admin, AccountRequest{Username: "c2-held", TenantID: "client-2", EnrollmentRequest: text})
	require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())
	before := ekStored(t, server, "c2-held")

	outsider := &Principal{ID: "client1-admin", TenantID: "client-1", Assurance: session.AssuranceStrong}
	mismatched, _ := ekRequestIn(t, ekRPID, "c2-held", ekTenant("client-1"))

	rec = putAccount(t, server, outsider, "c2-held", AccountUpdateRequest{EnrollmentRequest: mismatched})
	assert.Equal(t, http.StatusNotFound, rec.Code, "body: %s", rec.Body.String())
	assert.NotContains(t, rec.Body.String(), errCodeEnrollmentRequestWrongTenant)

	for _, body := range []AccountRequest{
		{Username: "c2-held", EnrollmentRequest: mismatched},
		{Username: "c2-held", TenantID: "client-1", EnrollmentRequest: mismatched},
	} {
		rec = postAccount(t, server, outsider, body)
		assert.Equal(t, http.StatusForbidden, rec.Code, "body: %s", rec.Body.String())
		assert.NotContains(t, rec.Body.String(), errCodeEnrollmentRequestWrongTenant)
	}
	ekRequireUnchanged(t, server, "c2-held", before)
}

// The begin options of the approved-key route carry the account's tenant (or root
// scope), so the agent can show where it registers and refuse another tenant.
func TestEnrollKey_BeginCarriesAccountScope(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		spec enrollKeySpec
		want string
	}{
		"tenant":     {permittedEnrollKeySpec(), `{"tenant_id":"msp-a"}`},
		"root scope": {enrollKeySpec{rootScope: true, rootAgent: true, flag: true}, `{"root_scope":true}`},
	} {
		t.Run(name, func(t *testing.T) {
			env := newEnrollKeyEnv(t, tc.spec)
			rec := env.begin(enrollKeyNonce(t))
			if tc.spec.rootScope {
				// A root agent account's begin needs a TPM proof; without one it is refused
				// before any options are sent, so its scope is checked on the encoder.
				body, err := withEnrollKeyScope(map[string]any{"publicKey": map[string]any{}}, env.stored())
				require.NoError(t, err)
				assert.JSONEq(t, tc.want, string(body["cfgmsEnrollment"]))
				return
			}
			var options map[string]json.RawMessage
			require.NoError(t, json.Unmarshal(beginData(t, rec), &options))
			assert.JSONEq(t, tc.want, string(options["cfgmsEnrollment"]))
			assert.Contains(t, options, "publicKey", "the creation options are unchanged")
		})
	}
}

// An approval records the scope its request named, and authorizes an enrollment only
// while that scope is the account's: an approval with no recorded scope (approved from
// a version 1 request before the tenant binding) or one naming another tenant
// authorizes neither begin nor finish, and both answer as for no approval.
func TestEnrollKey_ApprovalNamesTheAccountScope(t *testing.T) {
	t.Parallel()
	setScope := func(t *testing.T, env *enrollKeyEnv, tenantID string, rootScope bool) {
		t.Helper()
		acct := env.stored()
		acct.ApprovedKey.TenantID, acct.ApprovedKey.RootScope = tenantID, rootScope
		require.NoError(t, env.server.persistAccount(context.Background(), acct, "test"))
		dropAccountCache(env.server)
	}
	notApproved := func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()
		assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		assert.Equal(t, "ENROLLMENT_KEY_NOT_APPROVED", errCode(t, rec.Body.Bytes()))
		assert.NotContains(t, rec.Body.String(), "cfgmsEnrollment", "a refused begin discloses no scope")
	}

	t.Run("the approval records the request scope and it survives the store", func(t *testing.T) {
		env := newEnrollKeyEnv(t, permittedEnrollKeySpec())
		approved := env.stored().ApprovedKey
		require.NotNil(t, approved)
		assert.Equal(t, "msp-a", approved.TenantID)
		assert.False(t, approved.RootScope)

		root := newEnrollKeyEnv(t, enrollKeySpec{rootScope: true, flag: true, rootAgent: true})
		rootApproved := root.stored().ApprovedKey
		require.NotNil(t, rootApproved)
		assert.Empty(t, rootApproved.TenantID)
		assert.True(t, rootApproved.RootScope)
	})
	for name, scope := range map[string]struct {
		tenantID  string
		rootScope bool
	}{
		"no recorded scope": {},
		"another tenant":    {tenantID: "msp-b"},
		"root scope":        {rootScope: true},
	} {
		t.Run(name+" at begin", func(t *testing.T) {
			env := newEnrollKeyEnv(t, permittedEnrollKeySpec())
			setScope(t, env, scope.tenantID, scope.rootScope)
			notApproved(t, env.begin(enrollKeyNonce(t)))
			assert.Zero(t, syncMapLen(&env.server.passkeyEnrollKeySessions))
			env.requireApprovalKept()
		})
		t.Run(name+" between begin and finish", func(t *testing.T) {
			env := newEnrollKeyEnv(t, permittedEnrollKeySpec())
			nonce := enrollKeyNonce(t)
			body := env.ceremony(nonce, env.authenticator(env.key, nil))
			setScope(t, env, scope.tenantID, scope.rootScope)
			notApproved(t, env.finish(nonce, body))
			env.requireApprovalKept()
		})
	}
	t.Run("a root-scope account's approval must record root scope", func(t *testing.T) {
		env := newEnrollKeyEnv(t, enrollKeySpec{rootScope: true, flag: true, rootAgent: true})
		setScope(t, env, "", false)
		notApproved(t, env.begin(enrollKeyNonce(t)))
	})
	t.Run("the account's own scope registers", func(t *testing.T) {
		env := newEnrollKeyEnv(t, permittedEnrollKeySpec())
		setScope(t, env, "msp-a", false)
		rec := env.register()
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	})
}
