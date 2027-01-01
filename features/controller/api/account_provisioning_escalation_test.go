// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

// Epic #6825: a request that provisions a credential for an account (a reset, or an
// approved enrollment request) is refused when the account would sign in with a
// permission the caller does not hold, on PUT as on POST (Issue #4334). And a re-key
// never re-approves the credential it resets.
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/softauthn"
)

// escalationCaller is a principal scoped to tenantID holding exactly perms.
func escalationCaller(tenantID string, perms ...string) *Principal {
	return &Principal{ID: "caller-" + tenantID, TenantID: tenantID, Assurance: session.AssuranceStrong, Permissions: perms}
}

// rootEscalationCaller is a root-scope principal that is not implicit admin: it holds
// exactly perms, and not the passkey ceremony permissions, which a permission list never
// grants.
func rootEscalationCaller(perms ...string) *Principal {
	return &Principal{ID: "root-limited", Assurance: session.AssuranceStrong, GlobalScope: true, RootScoped: true, Permissions: perms}
}

// escalationPersonTarget creates username in client-1 holding perms and one passkey.
func escalationPersonTarget(t *testing.T, server *Server, username string, perms ...string) *account {
	t.Helper()
	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: username, TenantID: "client-1", Permissions: perms})
	require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())
	injectCredential(t, server, username, []byte(username+"-passkey"))
	dropAccountCache(server)
	return ekStored(t, server, username)
}

// escalationAgentTarget creates username in msp-a holding perms, with an approved key
// pending, no credential and the software-authenticator flag set.
func escalationAgentTarget(t *testing.T, server *Server, username string, perms ...string) *account {
	t.Helper()
	text, _ := ekRequestIn(t, aaguidRPID, username, ekTenant("msp-a"))
	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: username, TenantID: "msp-a", Permissions: perms, EnrollmentRequest: text})
	require.Equal(t, http.StatusCreated, rec.Code, "body: %s", rec.Body.String())
	ekSetStoredFlag(t, server, username)
	return ekStored(t, server, username)
}

// requireEscalationRefused asserts a 403 PERMISSION_ESCALATION that returned no link,
// wrote nothing and audited no credential change.
func requireEscalationRefused(t *testing.T, server *Server, rec *httptest.ResponseRecorder, username string, before *account) {
	t.Helper()
	body := rec.Body.String()
	assert.Equal(t, http.StatusForbidden, rec.Code, "body: %s", body)
	assert.Equal(t, "PERMISSION_ESCALATION", ekErrorCode(t, rec))
	assert.NotContains(t, body, "enrollment_magic_link")
	ekRequireUnchanged(t, server, username, before)
	assert.Empty(t, auditEntriesByAction(t, server, "account.credentials_reset"), "a refused write is not audited as done")
}

func TestAccounts_PutReset_RefusedForAccountHoldingPermissionCallerLacks(t *testing.T) {
	t.Parallel()
	server := ekShapeServer(t)
	before := escalationPersonTarget(t, server, "privileged-person", "certificate:rotate")
	caller := escalationCaller("client-1", "account:update")

	rec := putAccount(t, server, caller, "privileged-person", AccountUpdateRequest{ResetCredentials: true})
	requireEscalationRefused(t, server, rec, "privileged-person", before)
	assert.Contains(t, rec.Body.String(), "Cannot grant a permission you do not hold: certificate:rotate")
}

// The permissions the body sets are the ones checked: a reset that also lowers the
// account to permissions the caller holds is a reset of that lower account.
func TestAccounts_PutReset_ChecksPermissionsAfterTheUpdate(t *testing.T) {
	t.Parallel()
	server := ekShapeServer(t)
	escalationPersonTarget(t, server, "lowered-person", "certificate:rotate")
	caller := escalationCaller("client-1", "account:update", "steward:list")
	lowered := []string{"steward:list"}

	rec := putAccount(t, server, caller, "lowered-person", AccountUpdateRequest{ResetCredentials: true, Permissions: &lowered})
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	assert.NotEmpty(t, parseUpdateResponse(t, rec).EnrollmentMagicLink)
	assert.Equal(t, lowered, ekStored(t, server, "lowered-person").Permissions)
}

func TestAccounts_PutReset_CallerHoldingEveryPermissionSucceeds(t *testing.T) {
	t.Parallel()
	server := ekShapeServer(t)
	escalationPersonTarget(t, server, "peer-person", "certificate:rotate")
	caller := escalationCaller("client-1", "account:update", "certificate:rotate")

	rec := putAccount(t, server, caller, "peer-person", AccountUpdateRequest{ResetCredentials: true})
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	ur := parseUpdateResponse(t, rec)
	require.NotEmpty(t, ur.EnrollmentMagicLink)
	stored := ekStored(t, server, "peer-person")
	assert.Empty(t, stored.Credentials)
	assert.True(t, verifyEnrollmentToken(stored, ur.EnrollmentMagicLink))
}

// A PUT that changes no credential is not a provisioning: it is checked only for the
// permissions it names (the account's other permissions are not the caller's to hold).
func TestAccounts_PutWithoutProvisioning_IsNotCheckedForStoredPermissions(t *testing.T) {
	t.Parallel()
	server := ekShapeServer(t)
	escalationPersonTarget(t, server, "disable-target", "certificate:rotate")
	caller := escalationCaller("client-1", "account:update")
	disabled := true

	rec := putAccount(t, server, caller, "disable-target", AccountUpdateRequest{Disabled: &disabled})
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	assert.True(t, ekStored(t, server, "disable-target").Disabled)
}

func TestAccounts_PutEnrollmentRequest_RefusedForAgentHoldingPermissionCallerLacks(t *testing.T) {
	t.Parallel()
	server := ekShapeServer(t)
	before := escalationAgentTarget(t, server, "privileged-agent", "steward:list", "certificate:rotate")
	require.NotNil(t, before.ApprovedKey)
	caller := escalationCaller("msp-a", "account:update", "steward:list")
	text, _ := ekRequestIn(t, aaguidRPID, "privileged-agent", ekTenant("msp-a"))

	rec := putAccount(t, server, caller, "privileged-agent", AccountUpdateRequest{EnrollmentRequest: text})
	requireEscalationRefused(t, server, rec, "privileged-agent", before)
	assert.Contains(t, rec.Body.String(), "certificate:rotate")
	assert.Empty(t, auditEntriesByAction(t, server, "account.updated"))

	// The same caller with a reset is refused the same way.
	rec = putAccount(t, server, caller, "privileged-agent", AccountUpdateRequest{ResetCredentials: true, EnrollmentRequest: text})
	requireEscalationRefused(t, server, rec, "privileged-agent", before)
}

func TestAccounts_PutEnrollmentRequest_CallerHoldingEveryPermissionSucceeds(t *testing.T) {
	t.Parallel()
	server := ekShapeServer(t)
	escalationAgentTarget(t, server, "peer-agent", "steward:list", "certificate:rotate")
	caller := escalationCaller("msp-a", "account:update", "steward:list", "certificate:rotate")
	text, parsed := ekRequestIn(t, aaguidRPID, "peer-agent", ekTenant("msp-a"))

	rec := putAccount(t, server, caller, "peer-agent", AccountUpdateRequest{EnrollmentRequest: text})
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	stored := ekStored(t, server, "peer-agent")
	require.NotNil(t, stored.ApprovedKey)
	assert.Equal(t, parsed.Fingerprint, stored.ApprovedKey.Fingerprint)
}

// The check runs after the scope check: a caller outside the account's tenant gets the
// 404 it gets for any account out of its reach, never a 403 naming a stored permission.
func TestAccounts_PutProvisioning_OutOfScopeCallerGets404(t *testing.T) {
	t.Parallel()
	server := ekShapeServer(t)
	person := escalationPersonTarget(t, server, "scoped-person", "certificate:rotate")
	agent := escalationAgentTarget(t, server, "scoped-agent", "certificate:rotate")
	outsider := escalationCaller("msp-b", "account:update")
	text, _ := ekRequestIn(t, aaguidRPID, "scoped-agent", ekTenant("msp-a"))

	for _, tc := range []struct {
		username string
		before   *account
		body     AccountUpdateRequest
	}{
		{"scoped-person", person, AccountUpdateRequest{ResetCredentials: true}},
		{"scoped-agent", agent, AccountUpdateRequest{EnrollmentRequest: text}},
	} {
		rec := putAccount(t, server, outsider, tc.username, tc.body)
		assert.Equal(t, http.StatusNotFound, rec.Code, "body: %s", rec.Body.String())
		assert.Equal(t, "ACCOUNT_NOT_FOUND", ekErrorCode(t, rec))
		assert.NotContains(t, rec.Body.String(), "certificate:rotate")
		ekRequireUnchanged(t, server, tc.username, tc.before)
	}
}

// A root-scope account signs in as implicit admin, whatever its stored permissions: only
// an implicit-admin caller may provision a credential for it, and the refusal names no
// permission.
func TestAccounts_Provisioning_RootScopeAccountNeedsImplicitAdmin(t *testing.T) {
	t.Parallel()
	server := ekShapeServer(t)
	target := storeRootAccount(t, server, "root-human", false)
	injectCredential(t, server, "root-human", []byte("root-human-passkey"))
	dropAccountCache(server)
	before := ekStored(t, server, "root-human")
	caller := rootEscalationCaller("account:create", "account:update", "certificate:rotate")
	require.Empty(t, target.Permissions, "a stored empty set must not pass the check vacuously")

	rec := putAccount(t, server, caller, "root-human", AccountUpdateRequest{ResetCredentials: true})
	requireEscalationRefused(t, server, rec, "root-human", before)
	assert.Contains(t, rec.Body.String(), "Cannot provision a credential for an account broader than your own")
	assert.NotContains(t, rec.Body.String(), "do not hold")

	rec = postAccount(t, server, caller, AccountRequest{Username: "root-human", ResetCredentials: true})
	requireEscalationRefused(t, server, rec, "root-human", before)
	assert.Contains(t, rec.Body.String(), "Cannot provision a credential for an account broader than your own")

	rec = postAccount(t, server, caller, AccountRequest{Username: "root-minted", RootScope: true})
	assert.Equal(t, http.StatusForbidden, rec.Code, "body: %s", rec.Body.String())
	assert.Equal(t, "PERMISSION_ESCALATION", ekErrorCode(t, rec))
	minted, err := server.getAccount(context.Background(), "root-minted")
	require.NoError(t, err)
	assert.Nil(t, minted, "no root-scope account is created for a caller that is not implicit admin")

	rec = putAccount(t, server, testAdminPrincipal(), "root-human", AccountUpdateRequest{ResetCredentials: true})
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	assert.NotEmpty(t, parseUpdateResponse(t, rec).EnrollmentMagicLink)
}

// A root agent account signs in with the root-agent set: a caller that holds the whole
// set may approve its key; one missing a member may not.
func TestAccounts_PutEnrollmentRequest_RootAgentAccountChecksRootAgentSet(t *testing.T) {
	t.Parallel()
	server := ekShapeServer(t)
	storeRootAccount(t, server, "root-agent-x", true)
	before := ekStored(t, server, "root-agent-x")
	require.True(t, rootAgentSession(before))
	text, parsed := ekRequestIn(t, aaguidRPID, "root-agent-x", ekRootScope)

	var withoutAccountCreate []string
	for _, p := range rootAgentWant {
		if p != "account:create" {
			withoutAccountCreate = append(withoutAccountCreate, p)
		}
	}
	missing := rootEscalationCaller(append([]string{"account:update"}, withoutAccountCreate...)...)
	rec := putAccount(t, server, missing, "root-agent-x", AccountUpdateRequest{EnrollmentRequest: text})
	requireEscalationRefused(t, server, rec, "root-agent-x", before)
	assert.Contains(t, rec.Body.String(), "Cannot grant a permission you do not hold: account:create")

	// A ceremony permission written into a permission list is not held (Epic #6576): a
	// caller that lists the whole root-agent set still lacks the ceremonies.
	listed := rootEscalationCaller(append([]string{"account:update"}, rootAgentWant...)...)
	rec = putAccount(t, server, listed, "root-agent-x", AccountUpdateRequest{EnrollmentRequest: text})
	requireEscalationRefused(t, server, rec, "root-agent-x", before)
	assert.Contains(t, rec.Body.String(), "Cannot grant a permission you do not hold: webauthn:assert-presence\"",
		"the sorted root-agent set meets webauthn:assert-presence before webauthn:elevate")

	// The ceremonies are held only by a passkey account outside the root tenant, which
	// cannot reach a root-scope account, and by implicit admins: so only an implicit admin
	// holds the whole root-agent set and approves the key.
	rec = putAccount(t, server, testAdminPrincipal(), "root-agent-x", AccountUpdateRequest{EnrollmentRequest: text})
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
	stored := ekStored(t, server, "root-agent-x")
	require.NotNil(t, stored.ApprovedKey)
	assert.Equal(t, parsed.Fingerprint, stored.ApprovedKey.Fingerprint)

	// A reset clears the flag, so the account would sign in as implicit admin: a caller
	// that is not implicit admin is refused whatever it lists.
	next, _ := ekRequestIn(t, aaguidRPID, "root-agent-x", ekRootScope)
	before = ekStored(t, server, "root-agent-x")
	rec = putAccount(t, server, listed, "root-agent-x", AccountUpdateRequest{ResetCredentials: true, EnrollmentRequest: next})
	requireEscalationRefused(t, server, rec, "root-agent-x", before)
	assert.Contains(t, rec.Body.String(), "broader than your own")
}

// --- A re-key never re-approves the credential it resets (Epic #6825) ---

func TestAccounts_Rekey_RefusesTheCredentialBeingReset(t *testing.T) {
	t.Parallel()
	routes := []struct {
		name string
		send func(env *enrollKeyEnv, text string) (int, string)
	}{
		{"PUT", func(env *enrollKeyEnv, text string) (int, string) {
			rec := putAccount(env.t, env.server, testAdminPrincipal(), env.username,
				AccountUpdateRequest{ResetCredentials: true, EnrollmentRequest: text})
			return rec.Code, rec.Body.String()
		}},
		{"POST upsert", func(env *enrollKeyEnv, text string) (int, string) {
			rec := postAccount(env.t, env.server, testAdminPrincipal(),
				AccountRequest{Username: env.username, ResetCredentials: true, EnrollmentRequest: text})
			return rec.Code, rec.Body.String()
		}},
	}
	for _, route := range routes {
		t.Run(route.name, func(t *testing.T) {
			env := newEnrollKeyEnv(t, permittedEnrollKeySpec())
			require.Equal(t, http.StatusCreated, env.register().Code)
			before := env.stored()
			require.Len(t, before.Credentials, 1)

			// A request for the credential the account holds, signed by its own key.
			text, _, err := softauthn.NewEnrollmentRequest(env.key, aaguidRPID, env.username, env.scope(), env.credID)
			require.NoError(t, err)
			code, body := route.send(env, text)
			assert.Equal(t, http.StatusConflict, code, "body: %s", body)
			assert.Contains(t, body, errCodeEnrollmentRequestCurrentCredential)
			assert.Contains(t, body, "create a new authenticator")
			ekRequireUnchanged(t, env.server, env.username, before)

			// A request from a new authenticator re-keys the account.
			next, parsed := ekRequestIn(t, aaguidRPID, env.username, env.scope())
			code, body = route.send(env, next)
			require.Equal(t, http.StatusOK, code, "body: %s", body)
			stored := env.stored()
			assert.Empty(t, stored.Credentials)
			require.NotNil(t, stored.ApprovedKey)
			assert.Equal(t, parsed.Fingerprint, stored.ApprovedKey.Fingerprint)
		})
	}
}
