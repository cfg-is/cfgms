// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Epic #6825 (ADR-021 Amendment 14): an account created with an agent's signed
// enrollment request approves that key and mints no enrollment link.

package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/softauthn"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	ekRPID   = "cfgms.example.org"
	ekOrigin = "https://cfgms.example.org"
)

// ekServer is a server with WebAuthn configured for ekRPID.
func ekServer(t *testing.T) *Server {
	t.Helper()
	server := setupTestServer(t)
	ekSetWebAuthn(t, server)
	return server
}

func ekSetWebAuthn(t *testing.T, server *Server) {
	t.Helper()
	wa, err := NewWebAuthnFromConfig(ekRPID, ekRPID, []string{ekOrigin})
	require.NoError(t, err)
	server.SetWebAuthn(wa)
}

// ekRootTenant is the tenant ekRequest binds its request to: the tenant an account
// created by testAdminPrincipal without tenant_id or root_scope lands in (the caller's
// own tenant).
var ekRootTenant = softauthn.EnrollmentScope{TenantID: testRootTenantID}

// ekTenant is the tenant binding of a request for an account in tenantID.
func ekTenant(tenantID string) softauthn.EnrollmentScope {
	return softauthn.EnrollmentScope{TenantID: tenantID}
}

// ekRootScope is the tenant binding of a request for a root-scope account.
var ekRootScope = softauthn.EnrollmentScope{RootScope: true}

// ekRequest builds a signed enrollment request for rpID and account in ekRootTenant
// with a fresh key.
func ekRequest(t *testing.T, rpID, account string) (string, *softauthn.EnrollmentRequest) {
	t.Helper()
	return ekRequestIn(t, rpID, account, ekRootTenant)
}

// ekRequestIn is ekRequest for an account in the tenant (or root scope) scope names.
func ekRequestIn(t *testing.T, rpID, account string, scope softauthn.EnrollmentScope) (string, *softauthn.EnrollmentRequest) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	credID := make([]byte, 32)
	_, err = rand.Read(credID)
	require.NoError(t, err)
	text, req, err := softauthn.NewEnrollmentRequest(key, rpID, account, scope, credID)
	require.NoError(t, err)
	return text, req
}

// ekStored reads the account from the durable store, not the cache.
func ekStored(t *testing.T, server *Server, username string) *account {
	t.Helper()
	cached, err := server.getAccount(context.Background(), username)
	require.NoError(t, err)
	require.NotNil(t, cached)
	fresh, err := server.loadAccountFromStore(context.Background(), username, accountStorageTenant(cached.TenantID))
	require.NoError(t, err)
	require.NotNil(t, fresh)
	return fresh
}

// ekNothingStored asserts the store holds no record for username.
func ekNothingStored(t *testing.T, server *Server, username string) {
	t.Helper()
	dropAccountCache(server)
	acct, err := server.getAccount(context.Background(), username)
	require.NoError(t, err)
	assert.Nil(t, acct, "a refused request must store nothing")
}

func ekErrorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var resp struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Error.Code
}

func ekDataMap(t *testing.T, rec *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	var resp struct {
		Data map[string]interface{} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp.Data
}

// ekApprove creates username with the request and requires 201.
func ekApprove(t *testing.T, server *Server, username, text string) {
	t.Helper()
	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: username, EnrollmentRequest: text})
	require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())
}

func ekRevoke(t *testing.T, server *Server, p *Principal, username string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/accounts/"+username+"/enrollment-key/revoke", nil)
	req = withVars(withPrincipal(req, p), map[string]string{"username": username})
	rec := httptest.NewRecorder()
	server.handleRevokeEnrollmentKey(rec, req)
	return rec
}

func ekAuditDetails(t *testing.T, server *Server, action string) map[string]interface{} {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, server.auditManager.Flush(ctx))
	entries, err := server.auditManager.QueryEntries(ctx, &business.AuditFilter{Actions: []string{action}})
	require.NoError(t, err)
	require.Len(t, entries, 1)
	return entries[0].Details
}

func TestApprovedEnrollmentKey_Matches(t *testing.T) {
	t.Parallel()
	// A real registration yields the COSE key the stored credential carries.
	server, username := setupWebAuthnServer(t, aaguidRPID, []string{aaguidOrigin})
	other := [16]byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	auth := newSoftAuthenticator(t, &other)
	registerViaAdminRoute(t, server, username, auth)
	_, cred := storedCredentialFromStore(t, server, username)

	der, err := coseKeyPKIX(cred.PublicKey)
	require.NoError(t, err)
	approved := &approvedEnrollmentKey{CredentialID: cred.ID, PublicKey: der}

	t.Run("same key matches", func(t *testing.T) {
		assert.True(t, approved.matches(&cred))
	})
	t.Run("other key with the same credential ID does not", func(t *testing.T) {
		otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		_, req, err := softauthn.NewEnrollmentRequest(otherKey, aaguidRPID, username, ekRootTenant, cred.ID)
		require.NoError(t, err)
		assert.False(t, newApprovedEnrollmentKey(req, "admin", time.Now(), time.Hour).matches(&cred))
	})
	t.Run("other credential ID does not", func(t *testing.T) {
		moved := *approved
		moved.CredentialID = append([]byte("x"), cred.ID...)
		assert.False(t, moved.matches(&cred))
	})
	t.Run("garbage COSE does not", func(t *testing.T) {
		bad := cred
		bad.PublicKey = []byte("not a cose key")
		assert.False(t, approved.matches(&bad))
		_, err := coseKeyPKIX(bad.PublicKey)
		assert.Error(t, err)
	})
	t.Run("nil key or credential does not", func(t *testing.T) {
		var none *approvedEnrollmentKey
		assert.False(t, none.matches(&cred))
		assert.False(t, approved.matches(nil))
	})
}

func TestAccounts_CreateWithEnrollmentRequest_ApprovesKeyNoLink(t *testing.T) {
	t.Parallel()
	// The logger is injected at construction (a later assignment races the sweeps).
	logs := &captureAllLogger{}
	server := setupTestServerWithLogger(t, logs)
	ekSetWebAuthn(t, server)
	text, parsed := ekRequest(t, ekRPID, "agent-1")

	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "agent-1", EnrollmentRequest: text})
	require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())

	data := ekDataMap(t, rec)
	assert.NotContains(t, data, "enrollment_magic_link")
	assert.Equal(t, false, data["has_outstanding_enrollment_link"])
	key, ok := data["enrollment_key"].(map[string]interface{})
	require.True(t, ok, "response must carry enrollment_key")
	assert.Equal(t, parsed.Fingerprint, key["fingerprint"])
	assert.NotEmpty(t, key["credential_id"])
	assert.NotEmpty(t, key["approved_at"])
	approvedAt, err := time.Parse(time.RFC3339Nano, key["approved_at"].(string))
	require.NoError(t, err)
	expiresAt, err := time.Parse(time.RFC3339Nano, key["expires_at"].(string))
	require.NoError(t, err)
	assert.Equal(t, server.cfg.Registration.GetEnrollmentLinkTTL(), expiresAt.Sub(approvedAt),
		"an approval expires after the enrollment link TTL")

	dropAccountCache(server)
	stored := ekStored(t, server, "agent-1")
	require.NotNil(t, stored.ApprovedKey)
	assert.Equal(t, parsed.CredentialID, stored.ApprovedKey.CredentialID)
	assert.Equal(t, parsed.PublicKey, stored.ApprovedKey.PublicKey)
	assert.Equal(t, parsed.Fingerprint, stored.ApprovedKey.Fingerprint)
	assert.Equal(t, "test-mtls-admin", stored.ApprovedKey.ApprovedBy)
	assert.Equal(t, expiresAt, stored.ApprovedKey.ExpiresAt, "the expiry is stored with the approval")
	assert.False(t, enrollmentLinkOutstanding(stored))
	assert.Empty(t, stored.EnrollmentLinkHash)

	details := ekAuditDetails(t, server, "account.created")
	assert.Equal(t, false, details["enrollment_link_minted"])
	assert.Equal(t, true, details["enrollment_key_approved"])
	assert.Equal(t, parsed.Fingerprint, details["key_fingerprint"])
	signedPart, sigPart, _ := strings.Cut(strings.TrimPrefix(text, softauthn.EnrollmentRequestPrefix), ".")
	for k, v := range details {
		assert.NotContains(t, fmt.Sprint(v), text, "audit key %s must not carry the request", k)
		assert.NotContains(t, fmt.Sprint(v), signedPart, "audit key %s must not carry the request payload", k)
		lower := strings.ToLower(k)
		if strings.Contains(lower, "token") || strings.Contains(lower, "link") || strings.Contains(lower, "hash") {
			assert.Equal(t, "enrollment_link_minted", k, "no token, link or hash in the audit details")
		}
	}

	// The server's log output holds no enrollment link or token and no request text.
	captured := logs.captured()
	require.Contains(t, captured, "Web admin account provisioned", "the capture saw the create")
	assert.NotContains(t, captured, text)
	assert.NotContains(t, captured, signedPart)
	assert.NotContains(t, captured, sigPart)
	assert.NotContains(t, captured, softauthn.EnrollmentRequestPrefix)
	assert.NotContains(t, captured, "enrollment_magic_link")
	assert.NotContains(t, captured, "/enroll?")
	assert.NotContains(t, strings.ToLower(captured), "token=")
}

func TestAccounts_CreateWithoutRequest_AuditsNoKey(t *testing.T) {
	server := ekServer(t)
	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "person-1"})
	require.Equal(t, http.StatusCreated, rec.Code)
	token, _ := ekDataMap(t, rec)["enrollment_magic_link"].(string)
	require.NotEmpty(t, token)

	details := ekAuditDetails(t, server, "account.created")
	assert.Equal(t, true, details["enrollment_link_minted"])
	assert.Equal(t, false, details["enrollment_key_approved"])
	assert.NotContains(t, details, "key_fingerprint")
	for _, v := range details {
		assert.NotEqual(t, token, fmt.Sprint(v))
	}
	assert.Nil(t, ekStored(t, server, "person-1").ApprovedKey)
}

func TestAccounts_CreateWithEnrollmentRequest_Refusals(t *testing.T) {
	t.Parallel()
	admin := testAdminPrincipal()

	t.Run("tampered request is 400", func(t *testing.T) {
		server := ekServer(t)
		text, _ := ekRequest(t, ekRPID, "agent-t")
		tampered := text[:len(text)-4] + "AAAA"
		rec := postAccount(t, server, admin, AccountRequest{Username: "agent-t", EnrollmentRequest: tampered})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "INVALID_ENROLLMENT_REQUEST", ekErrorCode(t, rec))
		assert.NotContains(t, rec.Body.String(), tampered)
		ekNothingStored(t, server, "agent-t")
	})
	t.Run("wrong RP ID is 400", func(t *testing.T) {
		server := ekServer(t)
		text, _ := ekRequest(t, "other.example.org", "agent-w")
		rec := postAccount(t, server, admin, AccountRequest{Username: "agent-w", EnrollmentRequest: text})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "ENROLLMENT_REQUEST_WRONG_CONTROLLER", ekErrorCode(t, rec))
		ekNothingStored(t, server, "agent-w")
	})
	t.Run("WebAuthn not configured is 503", func(t *testing.T) {
		server := setupTestServer(t)
		text, _ := ekRequest(t, ekRPID, "agent-n")
		rec := postAccount(t, server, admin, AccountRequest{Username: "agent-n", EnrollmentRequest: text})
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, "WEBAUTHN_NOT_CONFIGURED", ekErrorCode(t, rec))
		ekNothingStored(t, server, "agent-n")
	})
	t.Run("request made for another account is 400", func(t *testing.T) {
		server := ekServer(t)
		text, _ := ekRequest(t, ekRPID, "agent-a")
		rec := postAccount(t, server, admin, AccountRequest{Username: "agent-b", EnrollmentRequest: text})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "ENROLLMENT_REQUEST_WRONG_ACCOUNT", ekErrorCode(t, rec))
		assert.NotContains(t, rec.Body.String(), "agent-a", "the refusal does not echo the request")
		ekNothingStored(t, server, "agent-b")
	})
	t.Run("another tenant's administrator cannot approve the request for an account of theirs", func(t *testing.T) {
		server := ekServer(t)
		seedAccountTenants(t, server)
		text, parsed := ekRequestIn(t, ekRPID, "c2-agent", ekTenant("client-2"))
		outsider := &Principal{ID: "client1-admin", TenantID: "client-1", Assurance: session.AssuranceStrong}
		rec := postAccount(t, server, outsider, AccountRequest{Username: "c1-capture", TenantID: "client-1", EnrollmentRequest: text})
		assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "ENROLLMENT_REQUEST_WRONG_ACCOUNT", ekErrorCode(t, rec))
		ekNothingStored(t, server, "c1-capture")

		// The intended administrator still approves it.
		rec = postAccount(t, server, admin, AccountRequest{Username: "c2-agent", TenantID: "client-2", EnrollmentRequest: text})
		require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, parsed.Fingerprint, ekStored(t, server, "c2-agent").ApprovedKey.Fingerprint)
	})
	t.Run("revoked credential ID is 409", func(t *testing.T) {
		server := ekServer(t)
		text, parsed := ekRequest(t, ekRPID, "agent-r")
		ekApprove(t, server, "agent-r", "")
		acct, err := server.getAccount(context.Background(), "agent-r")
		require.NoError(t, err)
		revoked := *acct
		revoked.RevokedCredentialIDs = [][]byte{parsed.CredentialID}
		require.NoError(t, server.persistAccount(context.Background(), &revoked, "test"))
		server.cacheAccount(&revoked)

		rec := postAccount(t, server, admin, AccountRequest{Username: "agent-r", EnrollmentRequest: text})
		assert.Equal(t, http.StatusConflict, rec.Code)
		assert.Equal(t, "CREDENTIAL_REVOKED", ekErrorCode(t, rec))
		assert.Nil(t, ekStored(t, server, "agent-r").ApprovedKey)
	})
	t.Run("enrolled account without reset is 409 and with reset succeeds", func(t *testing.T) {
		server, username := setupWebAuthnServer(t, aaguidRPID, []string{aaguidOrigin})
		other := [16]byte{9, 9, 9, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
		registerViaAdminRoute(t, server, username, newSoftAuthenticator(t, &other))
		text, parsed := ekRequest(t, aaguidRPID, username)

		rec := postAccount(t, server, admin, AccountRequest{Username: username, EnrollmentRequest: text})
		assert.Equal(t, http.StatusConflict, rec.Code)
		assert.Equal(t, "ALREADY_ENROLLED", ekErrorCode(t, rec))
		stored := ekStored(t, server, username)
		assert.Len(t, stored.Credentials, 1, "a refusal must not wipe credentials")
		assert.Nil(t, stored.ApprovedKey)

		rec = postAccount(t, server, admin, AccountRequest{Username: username, EnrollmentRequest: text, ResetCredentials: true})
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		assert.NotContains(t, ekDataMap(t, rec), "enrollment_magic_link")
		stored = ekStored(t, server, username)
		assert.Empty(t, stored.Credentials)
		require.NotNil(t, stored.ApprovedKey)
		assert.Equal(t, parsed.Fingerprint, stored.ApprovedKey.Fingerprint)
		assert.False(t, enrollmentLinkOutstanding(stored))
	})
}

func TestAccounts_Upsert_PendingKeyKeptAndNoLink(t *testing.T) {
	t.Parallel()
	server := ekServer(t)
	admin := testAdminPrincipal()
	text, parsed := ekRequest(t, ekRPID, "agent-u")
	ekApprove(t, server, "agent-u", text)

	rec := postAccount(t, server, admin, AccountRequest{Username: "agent-u", Permissions: []string{"steward:list"}})
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	data := ekDataMap(t, rec)
	assert.NotContains(t, data, "enrollment_magic_link")
	assert.Equal(t, false, data["has_outstanding_enrollment_link"])
	assert.NotNil(t, data["enrollment_key"])

	stored := ekStored(t, server, "agent-u")
	require.NotNil(t, stored.ApprovedKey)
	assert.Equal(t, parsed.Fingerprint, stored.ApprovedKey.Fingerprint)
	assert.False(t, enrollmentLinkOutstanding(stored))
	assert.Equal(t, []string{"steward:list"}, stored.Permissions)

	details := ekAuditDetails(t, server, "account.reset")
	assert.Equal(t, false, details["enrollment_key_approved"])
	assert.Equal(t, parsed.Fingerprint, details["carried_key_fingerprint"])
	assert.NotContains(t, details, "replaced_key_fingerprint")
	assert.NotContains(t, details, "key_fingerprint")
}

// A reset of an account with a pending key enrolls by a request: one without a request is
// refused and keeps the key; one with a new request replaces the key and audits both
// fingerprints. No link is minted either way.
func TestAccounts_Upsert_ResetOfPendingKeyAccount(t *testing.T) {
	t.Parallel()
	server := ekServer(t)
	text, parsed := ekRequest(t, ekRPID, "agent-x")
	ekApprove(t, server, "agent-x", text)

	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "agent-x", ResetCredentials: true})
	require.Equal(t, http.StatusConflict, rec.Code, "body: %s", rec.Body.String())
	assert.Equal(t, errCodeEnrollmentRequestRequired, ekErrorCode(t, rec))
	stored := ekStored(t, server, "agent-x")
	require.NotNil(t, stored.ApprovedKey, "the refused reset keeps the pending key")
	assert.Equal(t, parsed.Fingerprint, stored.ApprovedKey.Fingerprint)
	assert.False(t, enrollmentLinkOutstanding(stored))

	next, nextParsed := ekRequest(t, ekRPID, "agent-x")
	rec = postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "agent-x", ResetCredentials: true, EnrollmentRequest: next})
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	assert.NotContains(t, ekDataMap(t, rec), "enrollment_magic_link")
	stored = ekStored(t, server, "agent-x")
	require.NotNil(t, stored.ApprovedKey)
	assert.Equal(t, nextParsed.Fingerprint, stored.ApprovedKey.Fingerprint)
	assert.False(t, enrollmentLinkOutstanding(stored), "an account never holds both a link and a key")

	details := ekAuditDetails(t, server, "account.reset")
	assert.Equal(t, nextParsed.Fingerprint, details["key_fingerprint"])
	assert.Equal(t, parsed.Fingerprint, details["replaced_key_fingerprint"])
	assert.NotContains(t, details, "carried_key_fingerprint")
}

// A create that approves a new key over a pending one audits both fingerprints.
func TestAccounts_ApprovingOverPendingKeyAuditsReplacedKey(t *testing.T) {
	t.Parallel()
	server := ekServer(t)
	first, firstParsed := ekRequest(t, ekRPID, "agent-y")
	ekApprove(t, server, "agent-y", first)
	created := ekAuditDetails(t, server, "account.created")
	assert.NotContains(t, created, "replaced_key_fingerprint", "a new account replaces nothing")
	assert.NotContains(t, created, "carried_key_fingerprint")

	second, secondParsed := ekRequest(t, ekRPID, "agent-y")
	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "agent-y", EnrollmentRequest: second})
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	assert.Equal(t, secondParsed.Fingerprint, ekStored(t, server, "agent-y").ApprovedKey.Fingerprint)

	details := ekAuditDetails(t, server, "account.reset")
	assert.Equal(t, true, details["enrollment_key_approved"])
	assert.Equal(t, secondParsed.Fingerprint, details["key_fingerprint"])
	assert.Equal(t, firstParsed.Fingerprint, details["replaced_key_fingerprint"])
	assert.NotContains(t, details, "carried_key_fingerprint")
}

// An approval is made for the account where it is: an upsert that moves the account to
// another tenant or to root scope drops the pending key and mints no enrollment link:
// the administrator approves a request again in the new place.
func TestAccounts_Upsert_MoveDropsPendingKey(t *testing.T) {
	t.Parallel()
	admin := testAdminPrincipal()
	for name, move := range map[string]AccountRequest{
		"another tenant": {TenantID: "client-1"},
		"root scope":     {RootScope: true},
	} {
		t.Run(name, func(t *testing.T) {
			server := ekServer(t)
			seedAccountTenants(t, server)
			text, parsed := ekRequestIn(t, ekRPID, "agent-mv", ekTenant("client-2"))
			rec := postAccount(t, server, admin, AccountRequest{Username: "agent-mv", TenantID: "client-2", EnrollmentRequest: text})
			require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())

			move.Username = "agent-mv"
			rec = postAccount(t, server, admin, move)
			require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
			data := ekDataMap(t, rec)
			assert.NotContains(t, data, "enrollment_key")
			assert.NotContains(t, data, "enrollment_magic_link")

			stored := ekStored(t, server, "agent-mv")
			assert.Nil(t, stored.ApprovedKey, "the approval does not follow the account")
			assert.False(t, enrollmentLinkOutstanding(stored), "a pending agent account never gets a link")
			details := ekAuditDetails(t, server, "account.reset")
			assert.Equal(t, parsed.Fingerprint, details["replaced_key_fingerprint"])
			assert.NotContains(t, details, "carried_key_fingerprint")
		})
	}
	t.Run("same tenant named again keeps it", func(t *testing.T) {
		server := ekServer(t)
		seedAccountTenants(t, server)
		text, _ := ekRequestIn(t, ekRPID, "agent-st", ekTenant("client-2"))
		rec := postAccount(t, server, admin, AccountRequest{Username: "agent-st", TenantID: "client-2", EnrollmentRequest: text})
		require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())
		rec = postAccount(t, server, admin, AccountRequest{Username: "agent-st", TenantID: "client-2"})
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		assert.NotNil(t, ekStored(t, server, "agent-st").ApprovedKey)
	})
}

func TestAccounts_ReplacingPendingKeyNeutralisesLink(t *testing.T) {
	t.Parallel()
	server := ekServer(t)
	ekApprove(t, server, "agent-p", "")
	require.True(t, enrollmentLinkOutstanding(ekStored(t, server, "agent-p")))

	text, _ := ekRequest(t, ekRPID, "agent-p")
	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "agent-p", EnrollmentRequest: text})
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	stored := ekStored(t, server, "agent-p")
	assert.NotNil(t, stored.ApprovedKey)
	assert.False(t, enrollmentLinkOutstanding(stored))
	assert.NotEmpty(t, stored.EnrollmentLinkHash, "the link record is kept, revoked")
	assert.True(t, stored.EnrollmentLinkRevoked)
}

func TestAccounts_PutResetReplacesKeyOtherPutKeepsIt(t *testing.T) {
	t.Parallel()
	server := ekServer(t)
	admin := testAdminPrincipal()
	text, _ := ekRequest(t, ekRPID, "agent-m")
	ekApprove(t, server, "agent-m", text)

	rec := putAccount(t, server, admin, "agent-m", map[string]interface{}{"permissions": []string{"steward:list"}})
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	assert.NotNil(t, ekDataMap(t, rec)["enrollment_key"], "PUT response shows the key")
	assert.NotNil(t, ekStored(t, server, "agent-m").ApprovedKey)

	// A reset without a request is refused: the account enrolls by a request.
	rec = putAccount(t, server, admin, "agent-m", map[string]interface{}{"reset_credentials": true})
	require.Equal(t, http.StatusConflict, rec.Code, "body: %s", rec.Body.String())
	assert.Equal(t, errCodeEnrollmentRequestRequired, ekErrorCode(t, rec))
	assert.NotNil(t, ekStored(t, server, "agent-m").ApprovedKey, "the refused reset keeps the key")

	// A reset with a request replaces the key and mints no link.
	next, nextParsed := ekRequest(t, ekRPID, "agent-m")
	rec = putAccount(t, server, admin, "agent-m", map[string]interface{}{"reset_credentials": true, "enrollment_request": next})
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	data := ekDataMap(t, rec)
	assert.NotContains(t, data, "enrollment_magic_link")
	stored := ekStored(t, server, "agent-m")
	require.NotNil(t, stored.ApprovedKey)
	assert.Equal(t, nextParsed.Fingerprint, stored.ApprovedKey.Fingerprint)
	assert.False(t, enrollmentLinkOutstanding(stored))
}

func TestAccounts_GetAndListShowEnrollmentKey(t *testing.T) {
	t.Parallel()
	server := ekServer(t)
	admin := testAdminPrincipal()
	text, parsed := ekRequest(t, ekRPID, "agent-g")
	ekApprove(t, server, "agent-g", text)
	ekApprove(t, server, "person-g", "")
	dropAccountCache(server)

	req := withVars(withPrincipal(httptest.NewRequest(http.MethodGet, "/api/v1/accounts/agent-g", nil), admin),
		map[string]string{"username": "agent-g"})
	rec := httptest.NewRecorder()
	server.handleGetAccount(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	key, ok := ekDataMap(t, rec)["enrollment_key"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, parsed.Fingerprint, key["fingerprint"])

	_, list := listAccounts(t, server, admin)
	byName := map[string]AccountInfo{}
	for _, a := range list {
		byName[a.Username] = a
	}
	require.NotNil(t, byName["agent-g"].EnrollmentKey)
	assert.Equal(t, parsed.Fingerprint, byName["agent-g"].EnrollmentKey.Fingerprint)
	assert.Equal(t, base64URL(parsed.CredentialID), byName["agent-g"].EnrollmentKey.CredentialID)
	assert.False(t, byName["agent-g"].EnrollmentKey.ApprovedAt.IsZero())
	assert.True(t, byName["agent-g"].EnrollmentKey.ExpiresAt.After(byName["agent-g"].EnrollmentKey.ApprovedAt),
		"the list shows when the approval expires")
	assert.Nil(t, byName["person-g"].EnrollmentKey)
}

// An expired approval is still shown, with its expiry, until it is revoked or replaced.
func TestAccounts_GetShowsExpiredEnrollmentKey(t *testing.T) {
	t.Parallel()
	server := ekServer(t)
	text, _ := ekRequest(t, ekRPID, "agent-e")
	ekApprove(t, server, "agent-e", text)
	acct := ekStored(t, server, "agent-e")
	past := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	acct.ApprovedKey.ExpiresAt = past
	require.NoError(t, server.persistAccount(context.Background(), acct, "test"))
	dropAccountCache(server)

	req := withVars(withPrincipal(httptest.NewRequest(http.MethodGet, "/api/v1/accounts/agent-e", nil), testAdminPrincipal()),
		map[string]string{"username": "agent-e"})
	rec := httptest.NewRecorder()
	server.handleGetAccount(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	key, ok := ekDataMap(t, rec)["enrollment_key"].(map[string]interface{})
	require.True(t, ok, "an expired approval is still shown")
	expiresAt, err := time.Parse(time.RFC3339Nano, key["expires_at"].(string))
	require.NoError(t, err)
	assert.True(t, expiresAt.Equal(past))
}

func base64URL(b []byte) string {
	return (&approvedEnrollmentKey{CredentialID: b}).credentialIDString()
}

func TestAccounts_RevokeEnrollmentKey(t *testing.T) {
	t.Parallel()
	admin := testAdminPrincipal()

	t.Run("success clears the key in the store and audits", func(t *testing.T) {
		server := ekServer(t)
		text, parsed := ekRequest(t, ekRPID, "agent-v")
		ekApprove(t, server, "agent-v", text)

		rec := ekRevoke(t, server, admin, "agent-v")
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		data := ekDataMap(t, rec)
		assert.Equal(t, "agent-v", data["username"])
		assert.Equal(t, true, data["revoked"])
		assert.Equal(t, parsed.Fingerprint, data["fingerprint"])

		assert.Nil(t, ekStored(t, server, "agent-v").ApprovedKey)
		cached, err := server.getAccount(context.Background(), "agent-v")
		require.NoError(t, err)
		assert.Nil(t, cached.ApprovedKey)

		details := ekAuditDetails(t, server, "account.enrollment_key.revoked")
		assert.Equal(t, parsed.Fingerprint, details["key_fingerprint"])

		// A second revoke has nothing to revoke.
		rec = ekRevoke(t, server, admin, "agent-v")
		assert.Equal(t, http.StatusConflict, rec.Code)
		assert.Equal(t, "NO_PENDING_ENROLLMENT_KEY", ekErrorCode(t, rec))

		// The administrator may approve the same request again.
		rec = postAccount(t, server, admin, AccountRequest{Username: "agent-v", EnrollmentRequest: text})
		assert.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		assert.NotNil(t, ekStored(t, server, "agent-v").ApprovedKey)
	})
	t.Run("unknown account is 404", func(t *testing.T) {
		server := ekServer(t)
		rec := ekRevoke(t, server, admin, "nobody-here")
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})
	t.Run("out-of-tenant caller is 403 and learns nothing", func(t *testing.T) {
		server := ekServer(t)
		seedAccountTenants(t, server)
		text, _ := ekRequestIn(t, ekRPID, "c2-agent", ekTenant("client-2"))
		rec := postAccount(t, server, admin, AccountRequest{Username: "c2-agent", TenantID: "client-2", EnrollmentRequest: text})
		require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())
		rec = postAccount(t, server, admin, AccountRequest{Username: "c2-plain", TenantID: "client-2"})
		require.Equal(t, http.StatusCreated, rec.Code)

		outsider := &Principal{ID: "client1-admin", TenantID: "client-1", Assurance: session.AssuranceStrong}
		withKey := ekRevoke(t, server, outsider, "c2-agent")
		without := ekRevoke(t, server, outsider, "c2-plain")
		assert.Equal(t, http.StatusForbidden, withKey.Code)
		assert.Equal(t, withKey.Code, without.Code, "state must not change the answer")
		assert.NotNil(t, ekStored(t, server, "c2-agent").ApprovedKey)
	})
}

// The router applies the JSON validation middleware, which the direct handler calls skip.
func TestAccounts_EnrollmentKey_ThroughRouter(t *testing.T) {
	t.Parallel()
	server := ekServer(t)
	text, parsed := ekRequest(t, ekRPID, "router-agent")

	body, err := json.Marshal(AccountRequest{Username: "router-agent", EnrollmentRequest: text})
	require.NoError(t, err)
	req := makeAdminRequestWithPresence(t, server, http.MethodPost, "/api/v1/accounts", bytes.NewReader(body), "account:create")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	server.router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())
	assert.NotContains(t, ekDataMap(t, rec), "enrollment_magic_link")
	assert.Equal(t, parsed.Fingerprint, ekDataMap(t, rec)["enrollment_key"].(map[string]interface{})["fingerprint"])

	const path = "/api/v1/accounts/router-agent/enrollment-key/revoke"
	t.Run("unauthenticated is rejected", func(t *testing.T) {
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		assert.Equal(t, http.StatusUnauthorized, rec.Code)
	})
	t.Run("GET is not routed", func(t *testing.T) {
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, makeAdminRequest(t, http.MethodGet, path, nil))
		assert.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, rec.Code)
	})
	t.Run("strong admin revokes with no tap", func(t *testing.T) {
		req := makeAdminRequest(t, http.MethodPost, path, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		assert.Nil(t, ekStored(t, server, "router-agent").ApprovedKey)
	})
}

// --- An account that enrolls only by an enrollment request gets no link (Epic #6825) ---

// ekAgentShape builds, on a server with WebAuthn for aaguidRPID and the tenant tree, one
// account in msp-a of a shape that enrolls only by an enrollment request.
type ekAgentShape struct {
	name  string
	build func(t *testing.T, server *Server, username string)
}

// ekPersonAccount creates username in msp-a without an enrollment request (it gets a link).
func ekPersonAccount(t *testing.T, server *Server, username string) {
	t.Helper()
	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: username, TenantID: "msp-a"})
	require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())
}

// ekSetStoredFlag sets the software-authenticator flag on the stored record directly, as
// a prior tap would have, leaving any link the record holds as it was.
func ekSetStoredFlag(t *testing.T, server *Server, username string) {
	t.Helper()
	acct := ekStored(t, server, username)
	acct.AllowSoftwareAuthenticator = true
	require.NoError(t, server.persistAccount(context.Background(), acct, "test"))
	dropAccountCache(server)
}

var ekAgentShapes = []ekAgentShape{
	{"software-authenticator flag set", func(t *testing.T, server *Server, username string) {
		ekPersonAccount(t, server, username)
		ekSetStoredFlag(t, server, username)
	}},
	{"approved key pending", func(t *testing.T, server *Server, username string) {
		text, _ := ekRequestIn(t, aaguidRPID, username, ekTenant("msp-a"))
		rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: username, TenantID: "msp-a", EnrollmentRequest: text})
		require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())
	}},
	{"holds a software credential", func(t *testing.T, server *Server, username string) {
		ekPersonAccount(t, server, username)
		injectCredentialWith(t, server, username, WebAuthnCredential{ID: []byte("agent-software-cred"), AAGUID: softauthn.AAGUID[:]})
		dropAccountCache(server)
	}},
}

// ekShapeServer is a server with WebAuthn for aaguidRPID and the tenant tree.
func ekShapeServer(t *testing.T) *Server {
	t.Helper()
	server := setupTestServer(t)
	seedAccountTenants(t, server)
	wa, err := NewWebAuthnFromConfig(aaguidRPID, aaguidRPID, []string{aaguidOrigin})
	require.NoError(t, err)
	server.SetWebAuthn(wa)
	return server
}

// ekRequireUnchanged asserts the stored record is the one before the refused write.
func ekRequireUnchanged(t *testing.T, server *Server, username string, before *account) {
	t.Helper()
	dropAccountCache(server)
	after := ekStored(t, server, username)
	assert.Equal(t, before.Version, after.Version, "a refusal writes nothing")
	assert.Equal(t, before.Credentials, after.Credentials)
	assert.Equal(t, before.AllowSoftwareAuthenticator, after.AllowSoftwareAuthenticator)
	assert.Equal(t, before.EnrollmentLinkHash, after.EnrollmentLinkHash, "no link is minted")
	assert.Equal(t, before.EnrollmentLinkRevoked, after.EnrollmentLinkRevoked)
	assert.Equal(t, before.ApprovedKey.info(), after.ApprovedKey.info())
}

func TestAccounts_ResetWithoutRequestRefusedForAgentAccounts(t *testing.T) {
	t.Parallel()
	const username = "agent-shape"
	for _, shape := range ekAgentShapes {
		t.Run("PUT/"+shape.name, func(t *testing.T) {
			server := ekShapeServer(t)
			shape.build(t, server, username)
			before := ekStored(t, server, username)
			require.True(t, before.enrollmentRequestOnly())

			rec := putAccount(t, server, testAdminPrincipal(), username, AccountUpdateRequest{ResetCredentials: true})
			assert.Equal(t, http.StatusConflict, rec.Code, "body: %s", rec.Body.String())
			assert.Equal(t, errCodeEnrollmentRequestRequired, ekErrorCode(t, rec))
			assert.NotContains(t, rec.Body.String(), "enrollment_magic_link")
			ekRequireUnchanged(t, server, username, before)
			assert.Empty(t, auditEntriesByAction(t, server, "account.credentials_reset"), "a refused reset is not audited as done")
		})
		t.Run("POST upsert/"+shape.name, func(t *testing.T) {
			server := ekShapeServer(t)
			shape.build(t, server, username)
			before := ekStored(t, server, username)

			rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: username, ResetCredentials: true})
			assert.Equal(t, http.StatusConflict, rec.Code, "body: %s", rec.Body.String())
			assert.Equal(t, errCodeEnrollmentRequestRequired, ekErrorCode(t, rec))
			assert.NotContains(t, rec.Body.String(), "enrollment_magic_link")
			ekRequireUnchanged(t, server, username, before)
			assert.Empty(t, auditEntriesByAction(t, server, "account.reset"))
		})
	}
	t.Run("PUT/person account still gets a link", func(t *testing.T) {
		server := ekShapeServer(t)
		ekPersonAccount(t, server, "person-r")
		injectCredential(t, server, "person-r", []byte("person-passkey"))
		require.False(t, ekStored(t, server, "person-r").enrollmentRequestOnly())

		rec := putAccount(t, server, testAdminPrincipal(), "person-r", AccountUpdateRequest{ResetCredentials: true})
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		ur := parseUpdateResponse(t, rec)
		require.NotEmpty(t, ur.EnrollmentMagicLink)
		stored := ekStored(t, server, "person-r")
		assert.Empty(t, stored.Credentials)
		assert.True(t, verifyEnrollmentToken(stored, ur.EnrollmentMagicLink))
	})
}

// The refusal runs after the scope check: a caller who may not touch the account gets
// the answer it gets for any account out of its reach, not the 409.
func TestAccounts_ResetWithoutRequestRefusalIsNoExistenceOracle(t *testing.T) {
	t.Parallel()
	server := ekShapeServer(t)
	ekAgentShapes[0].build(t, server, "agent-o")
	before := ekStored(t, server, "agent-o")
	outsider := &Principal{ID: "mspb-admin", TenantID: "msp-b", Assurance: session.AssuranceStrong,
		Permissions: []string{"account:create", "account:update"}}

	rec := putAccount(t, server, outsider, "agent-o", AccountUpdateRequest{ResetCredentials: true})
	assert.Equal(t, http.StatusNotFound, rec.Code, "body: %s", rec.Body.String())
	assert.Equal(t, "ACCOUNT_NOT_FOUND", ekErrorCode(t, rec))

	rec = postAccount(t, server, outsider, AccountRequest{Username: "agent-o", ResetCredentials: true})
	assert.Equal(t, http.StatusForbidden, rec.Code, "body: %s", rec.Body.String())
	assert.Equal(t, "FORBIDDEN", ekErrorCode(t, rec))
	ekRequireUnchanged(t, server, "agent-o", before)
}

// A refused reset leaves the account's live sessions alone: nothing was reset.
func TestAccounts_ResetWithoutRequestRefusalKeepsSessions(t *testing.T) {
	t.Parallel()
	srv, username := setupPasskeySessionServer(t)
	loginRec := doPasskeyLogin(t, srv, username, "")
	require.Equal(t, http.StatusOK, loginRec.Code, "login body: %s", loginRec.Body.String())
	sessionToken := extractCookie(loginRec, cookieWebSession)
	require.NotEmpty(t, sessionToken)
	ekSetStoredFlag(t, srv, username)

	rec := putAccount(t, srv, testAdminPrincipal(), username, AccountUpdateRequest{ResetCredentials: true})
	require.Equal(t, http.StatusConflict, rec.Code, "body: %s", rec.Body.String())
	_, err := srv.webSessionManager.Validate(context.Background(), sessionToken)
	assert.NoError(t, err, "a refused reset revokes no session")
}

// An upsert without reset of a flagged account with no credential and no approved key
// mints no link and neutralises the residual one; the rest of the upsert lands.
func TestAccounts_UpsertOfFlaggedAccountMintsNoLink(t *testing.T) {
	t.Parallel()
	server := ekShapeServer(t)
	ekAgentShapes[0].build(t, server, "agent-f")
	require.True(t, enrollmentLinkOutstanding(ekStored(t, server, "agent-f")), "the residual link")

	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: "agent-f", Permissions: []string{"steward:list"}})
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	data := ekDataMap(t, rec)
	assert.NotContains(t, data, "enrollment_magic_link")
	assert.Equal(t, false, data["has_outstanding_enrollment_link"])

	stored := ekStored(t, server, "agent-f")
	assert.False(t, enrollmentLinkOutstanding(stored))
	assert.True(t, stored.EnrollmentLinkRevoked, "the residual link is neutralised")
	assert.True(t, stored.AllowSoftwareAuthenticator, "the upsert leaves the flag")
	assert.Nil(t, stored.ApprovedKey)
	assert.Equal(t, []string{"steward:list"}, stored.Permissions)
	assert.Equal(t, false, ekAuditDetails(t, server, "account.reset")["enrollment_link_minted"])
}

// PUT with reset_credentials and an enrollment request re-keys an agent account: the
// credentials and the flag are cleared, the key is approved, no link is minted, the
// sessions are revoked and the audit records the approval. Once the flag is set again
// the agent registers the new key through the approved-key route.
func TestAccounts_PutResetWithEnrollmentRequestRekeysAgent(t *testing.T) {
	t.Parallel()
	env := newEnrollKeyEnv(t, permittedEnrollKeySpec())
	require.Equal(t, http.StatusCreated, env.register().Code)
	require.True(t, env.stored().hasSoftwareCredential())

	// The agent's new key.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	credID := make([]byte, 32)
	_, err = rand.Read(credID)
	require.NoError(t, err)
	text, parsed, err := softauthn.NewEnrollmentRequest(key, aaguidRPID, env.username, env.scope(), credID)
	require.NoError(t, err)
	env.key, env.credID = key, credID

	rec := putAccount(t, env.server, testAdminPrincipal(), env.username,
		AccountUpdateRequest{ResetCredentials: true, EnrollmentRequest: text})
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	data := ekDataMap(t, rec)
	assert.NotContains(t, data, "enrollment_magic_link")
	assert.Equal(t, false, data["has_outstanding_enrollment_link"])
	shown, ok := data["enrollment_key"].(map[string]interface{})
	require.True(t, ok, "the response shows the approved key")
	assert.Equal(t, parsed.Fingerprint, shown["fingerprint"])

	stored := env.stored()
	assert.Empty(t, stored.Credentials)
	require.NotNil(t, stored.ApprovedKey)
	assert.Equal(t, parsed.Fingerprint, stored.ApprovedKey.Fingerprint)
	assert.Equal(t, credID, stored.ApprovedKey.CredentialID)
	assert.False(t, stored.AllowSoftwareAuthenticator, "the reset clears the flag")
	assert.False(t, enrollmentLinkOutstanding(stored), "no link is minted")

	details := ekAuditDetails(t, env.server, "account.credentials_reset")
	assert.Equal(t, false, details["enrollment_link_minted"])
	assert.Equal(t, true, details["enrollment_key_approved"])
	assert.Equal(t, parsed.Fingerprint, details["key_fingerprint"])
	assert.Equal(t, "allow_software_authenticator", details["flag_cleared"])

	// Without the flag the policy refuses the new key; the approval stays.
	refused := env.register()
	assert.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())
	env.requireApprovalKept()

	// The flag is set again through its route, and the agent registers.
	r := mux.NewRouter()
	registerSoftwareAuthenticatorFlagRoutes(env.server, r.PathPrefix("/api/v1").Subrouter())
	f := &flagFixture{tb: t, srv: env.server, mux: r}
	flagRec := f.put(env.username, `{"enabled":true}`, rootCaller(), true)
	require.Equal(t, http.StatusOK, flagRec.Code, flagRec.Body.String())

	registered := env.register()
	require.Equal(t, http.StatusCreated, registered.Code, registered.Body.String())
	final := env.stored()
	require.Len(t, final.Credentials, 1)
	assert.Equal(t, credID, final.Credentials[0].ID)
	assert.True(t, final.Credentials[0].isSoftwareAuthenticator())
	assert.Nil(t, final.ApprovedKey)
}

func TestAccounts_PutEnrollmentRequest(t *testing.T) {
	t.Parallel()
	admin := testAdminPrincipal()
	t.Run("without reset on an enrolled account is 409", func(t *testing.T) {
		env := newEnrollKeyEnv(t, permittedEnrollKeySpec())
		require.Equal(t, http.StatusCreated, env.register().Code)
		before := env.stored()
		text, _ := ekRequestIn(t, aaguidRPID, env.username, env.scope())

		rec := putAccount(t, env.server, admin, env.username, AccountUpdateRequest{EnrollmentRequest: text})
		assert.Equal(t, http.StatusConflict, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "ALREADY_ENROLLED", ekErrorCode(t, rec))
		ekRequireUnchanged(t, env.server, env.username, before)
	})
	t.Run("without reset on an account with no credential approves the key", func(t *testing.T) {
		server := ekShapeServer(t)
		ekPersonAccount(t, server, "person-k")
		require.True(t, enrollmentLinkOutstanding(ekStored(t, server, "person-k")))
		text, parsed := ekRequestIn(t, aaguidRPID, "person-k", ekTenant("msp-a"))

		rec := putAccount(t, server, admin, "person-k", AccountUpdateRequest{EnrollmentRequest: text})
		require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		assert.NotContains(t, ekDataMap(t, rec), "enrollment_magic_link")
		stored := ekStored(t, server, "person-k")
		require.NotNil(t, stored.ApprovedKey)
		assert.Equal(t, parsed.Fingerprint, stored.ApprovedKey.Fingerprint)
		assert.False(t, enrollmentLinkOutstanding(stored), "the link is neutralised beside the key")
		assert.True(t, stored.EnrollmentLinkRevoked)

		details := ekAuditDetails(t, server, "account.updated")
		assert.Equal(t, true, details["enrollment_key_approved"])
		assert.Equal(t, parsed.Fingerprint, details["key_fingerprint"])
		assert.Equal(t, false, details["enrollment_link_minted"])
	})
	t.Run("request made for another account is 400", func(t *testing.T) {
		server := ekShapeServer(t)
		ekPersonAccount(t, server, "person-w")
		before := ekStored(t, server, "person-w")
		text, _ := ekRequest(t, aaguidRPID, "someone-else")

		rec := putAccount(t, server, admin, "person-w", AccountUpdateRequest{ResetCredentials: true, EnrollmentRequest: text})
		assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "ENROLLMENT_REQUEST_WRONG_ACCOUNT", ekErrorCode(t, rec))
		assert.NotContains(t, rec.Body.String(), "someone-else")
		ekRequireUnchanged(t, server, "person-w", before)
	})
	t.Run("request made for another controller is 400", func(t *testing.T) {
		server := ekShapeServer(t)
		ekPersonAccount(t, server, "person-c")
		before := ekStored(t, server, "person-c")
		text, _ := ekRequest(t, "other.example.org", "person-c")

		rec := putAccount(t, server, admin, "person-c", AccountUpdateRequest{ResetCredentials: true, EnrollmentRequest: text})
		assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "ENROLLMENT_REQUEST_WRONG_CONTROLLER", ekErrorCode(t, rec))
		ekRequireUnchanged(t, server, "person-c", before)
	})
	t.Run("tampered request is 400", func(t *testing.T) {
		server := ekShapeServer(t)
		ekPersonAccount(t, server, "person-t")
		text, _ := ekRequest(t, aaguidRPID, "person-t")
		rec := putAccount(t, server, admin, "person-t", AccountUpdateRequest{EnrollmentRequest: text[:len(text)-4] + "AAAA"})
		assert.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "INVALID_ENROLLMENT_REQUEST", ekErrorCode(t, rec))
	})
}
