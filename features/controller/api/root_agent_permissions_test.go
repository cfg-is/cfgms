// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #6225: the permission set of a flagged root-scope agent account (ADR-021
// Amendment 11). The principals here are built by the real accountSessionScope,
// bearerSessionPrincipal and sessionPrincipalRefresh, against accounts stored in the
// real account store.

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/initialization"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// rootAgentWant is the allowlist the story names, spelled out here independently of
// rootAgentPermissions so a changed set fails.
var rootAgentWant = []string{
	"webauthn:assert-presence", "webauthn:elevate",
	"tenant:create", "tenant:list", "tenant:read",
	"account:create",
	"steward:list", "steward:read", "steward:read-scripts", "steward:execute-scripts",
	"operator-payload:sign",
	"workflow:publish", "workflow:read", "workflow:list",
	"module:approve", "module:list-approvals",
}

// storeRootAccount creates a root-scope account through the real create path and sets
// the software-authenticator flag directly on the stored record when flagged.
func storeRootAccount(t *testing.T, server *Server, username string, flagged bool) *account {
	t.Helper()
	rec := postAccount(t, server, testAdminPrincipal(), AccountRequest{Username: username, RootScope: true})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	ctx := context.Background()
	acct, err := server.loadAccountFromStore(ctx, username, "")
	require.NoError(t, err)
	require.NotNil(t, acct)
	acct.AllowSoftwareAuthenticator = flagged
	require.NoError(t, server.persistAccount(ctx, acct, "test"))
	dropAccountCache(server)
	got, err := server.getAccount(ctx, username)
	require.NoError(t, err)
	require.NotNil(t, got)
	return got
}

// sessionPrincipalFor builds the principal a Bearer session of acct carries.
func sessionPrincipalFor(server *Server, acct *account) *Principal {
	scope := server.accountSessionScope(context.Background(), acct)
	sess := &session.Session{PrincipalID: acct.ID, Assurance: session.AssuranceStrong}
	return bearerSessionPrincipal(sess, acct, scope)
}

func TestRootAgentPermissions_ExactSet(t *testing.T) {
	got := make([]string, 0, len(rootAgentPermissions))
	for id, allowed := range rootAgentPermissions {
		require.True(t, allowed, "an entry in the set must be true: %s", id)
		got = append(got, id)
	}
	want := append([]string(nil), rootAgentWant...)
	sort.Strings(got)
	sort.Strings(want)
	assert.Len(t, want, 16)
	assert.Equal(t, want, got, "the root agent allowlist is exactly the 16 permissions the story names")

	// The signing roster and the publish check answer true for any root-scope account;
	// they agree with the route check only while both stay members.
	assert.True(t, rootAgentPermitted("operator-payload:sign"))
	assert.True(t, rootAgentPermitted("workflow:publish"))
	assert.True(t, accountHoldsOperatorPayloadSigning(&account{RootScope: true}))
	assert.True(t, setupTestServer(t).accountHoldsWorkflowPublish(context.Background(), &account{RootScope: true}, "msp-a"))
	assert.Equal(t, OperatorPayloadSignGrant, "operator-payload:sign")
	assert.Equal(t, workflow.PublishPermission, "workflow:publish")

	// Only the two presence/step-up permissions are outside knownPermissions.
	for _, id := range rootAgentWant {
		_, inAssurance := permissionAssurance[id]
		if knownPermissions[id] {
			continue
		}
		assert.True(t, id == "webauthn:assert-presence" || id == "webauthn:elevate",
			"%s is outside knownPermissions and is not one of the two presence permissions", id)
		assert.True(t, inAssurance, "%s is outside knownPermissions and must be in permissionAssurance", id)
	}
}

func TestRootAgentPermissions_DefaultDeny(t *testing.T) {
	server := setupTestServer(t)
	agent := storeRootAccount(t, server, "agent-root", true)
	p := sessionPrincipalFor(server, agent)

	assert.True(t, p.RootAgent)
	assert.False(t, p.ImplicitAdmin, "a flagged root account does not receive ImplicitAdmin")
	assert.NotNil(t, p.Permissions)
	assert.Empty(t, p.Permissions)
	// Scope is untouched: the agent crosses tenants exactly like a human root account.
	assert.True(t, p.GlobalScope)
	assert.True(t, p.AccountBound)
	assert.True(t, p.RootScoped)

	allowed := map[string]bool{}
	for _, id := range rootAgentWant {
		allowed[id] = true
		assert.True(t, server.hasPermission(p, id), "allowlisted: %s", id)
	}
	universe := map[string]bool{}
	for id := range knownPermissions {
		universe[id] = true
	}
	for id := range permissionAssurance {
		universe[id] = true
	}
	require.Greater(t, len(universe), len(allowed))
	for id := range universe {
		if allowed[id] {
			continue
		}
		assert.False(t, server.hasPermission(p, id), "default deny: %s", id)
	}
	assert.False(t, server.hasPermission(p, "not:a-permission"))
	assert.False(t, server.hasPermission(p, "*"))
	assert.False(t, server.hasPermission(p, "account:set-software-authenticator"), "a flagged account cannot clear its own flag")

	// The same principal through the web-cookie constructor.
	webSess := &session.Session{PrincipalID: agent.ID, Assurance: session.AssuranceStrong}
	web := webSessionPrincipal(webSess, agent, server.accountSessionScope(context.Background(), agent), true)
	assert.True(t, web.RootAgent)
	assert.False(t, web.ImplicitAdmin)
	assert.False(t, server.hasPermission(web, "rbac:create-role"))
	assert.True(t, server.hasPermission(web, "module:approve"))
}

func TestRootAgentPermissions_HumanRootKeepsImplicitAdmin(t *testing.T) {
	server := setupTestServer(t)
	human := storeRootAccount(t, server, "human-root", false)
	p := sessionPrincipalFor(server, human)

	assert.False(t, p.RootAgent)
	assert.True(t, p.ImplicitAdmin)
	for id := range knownPermissions {
		assert.True(t, server.hasPermission(p, id), id)
	}
	for id := range permissionAssurance {
		assert.True(t, server.hasPermission(p, id), id)
	}
}

func TestRootAgentPermissions_TenantAccountIsNeverRootAgent(t *testing.T) {
	// The flag on a tenant-scoped account does not make it a root agent.
	acct := &account{ID: "t-1", Username: "tenant-user", TenantID: "msp-a", AllowSoftwareAuthenticator: true, Permissions: []string{"steward:list"}}
	server := setupTestServer(t)
	p := sessionPrincipalFor(server, acct)
	assert.False(t, p.RootAgent)
	assert.False(t, p.ImplicitAdmin)
	assert.True(t, server.hasPermission(p, "steward:list"))
	assert.False(t, server.hasPermission(p, "module:approve"))
}

func TestRootAgentPermissions_RefreshMatchesSessionScopeAndFollowsTheFlag(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	server := setupTestServer(t)
	acct := storeRootAccount(t, server, "agent-refresh", true)
	orig := sessionPrincipalFor(server, acct)

	setFlag := func(v bool) {
		stored, err := server.loadAccountFromStore(ctx, "agent-refresh", "")
		require.NoError(t, err)
		stored.AllowSoftwareAuthenticator = v
		require.NoError(t, server.persistAccount(ctx, stored, "test"))
		dropAccountCache(server)
	}

	// Flagged: the refresh yields the same answer as accountSessionScope.
	refreshed, ok := server.sessionPrincipalRefresh(orig, false)(ctx)
	require.True(t, ok)
	assert.True(t, refreshed.RootAgent)
	assert.False(t, refreshed.ImplicitAdmin, "the refresh must not restore ImplicitAdmin")
	assert.NotNil(t, refreshed.Permissions)
	assert.Empty(t, refreshed.Permissions)
	assert.Equal(t, orig.GlobalScope, refreshed.GlobalScope)
	assert.Equal(t, orig.AccountBound, refreshed.AccountBound)

	// A principal built while the account was a human root account loses ImplicitAdmin
	// on the next refresh once the flag is set.
	setFlag(false)
	humanAcct, err := server.getAccountByID(ctx, acct.ID)
	require.NoError(t, err)
	humanPrincipal := sessionPrincipalFor(server, humanAcct)
	require.True(t, humanPrincipal.ImplicitAdmin)
	setFlag(true)
	stripped, ok := server.sessionPrincipalRefresh(humanPrincipal, false)(ctx)
	require.True(t, ok)
	assert.False(t, stripped.ImplicitAdmin)
	assert.True(t, stripped.RootAgent)
	assert.False(t, server.hasPermission(stripped, "rbac:create-role"))

	// Clearing the flag restores ImplicitAdmin on the next request.
	setFlag(false)
	restored, ok := server.sessionPrincipalRefresh(stripped, false)(ctx)
	require.True(t, ok)
	assert.True(t, restored.ImplicitAdmin)
	assert.False(t, restored.RootAgent)
	assert.True(t, server.hasPermission(restored, "rbac:create-role"))
}

func TestRootAgentPermissions_RestrictionIgnoresTheSettingAndTheCredential(t *testing.T) {
	t.Parallel()
	// The limit keys on the flag alone: a human credential on the account, or the
	// root-agent setting being off, does not return the account to full admin.
	server := setupTestServer(t)
	server.SetSoftwareAuthenticatorRootAgentAccounts(false)
	acct := storeRootAccount(t, server, "agent-limited", true)
	acct.Credentials = append(acct.Credentials, WebAuthnCredential{ID: []byte("human"), AAGUID: make([]byte, 16)})
	acct.CertBindings = []CertBinding{{Serial: "1"}}
	p := sessionPrincipalFor(server, acct)
	assert.True(t, p.RootAgent)
	assert.False(t, p.ImplicitAdmin)
}

func TestRootAgentPermissions_CredentialRequestApproveGate(t *testing.T) {
	// A RootAgent principal is RootScoped, GlobalScope and Strong, so only the explicit
	// check keeps it out of the root-scope-marker gate.
	agent := &Principal{RootAgent: true, RootScoped: true, GlobalScope: true, AccountBound: true, Assurance: session.AssuranceStrong}
	assert.False(t, principalHasCertifiedRootScope(agent))
	assert.False(t, principalMayAdministerController(agent))

	human := &Principal{ImplicitAdmin: true, RootScoped: true, GlobalScope: true, AccountBound: true, Assurance: session.AssuranceStrong}
	assert.True(t, principalHasCertifiedRootScope(human))
	assert.True(t, principalMayAdministerController(human))
}

// TestRootAgentPermissions_AdminCertPrincipalIsLimited is the [REQUIRED TEST] of Issue
// #6690: the restriction holds for an admin certificate bound to a flagged root-scope
// account, and the same certificate is a full administrator once the flag is cleared.
func TestRootAgentPermissions_AdminCertPrincipalIsLimited(t *testing.T) {
	server := setupTestServer(t)

	t.Setenv("ProgramData", t.TempDir())
	root := initialization.ControllerBaseDir()
	require.NoError(t, os.MkdirAll(root, 0o700))
	cfg := bootstrapTestConfig(t, root)
	cfg.DataDir = server.cfg.DataDir
	logger := logging.NewNoopLogger()
	_, err := initialization.Run(cfg, logger)
	require.NoError(t, err, "first boot")
	bundlePath := filepath.Join(root, "ops-agent.bundle.yaml")
	require.NoError(t, initialization.IssueAdminBundle(cfg, logger, "ops-agent", bundlePath, true))
	peer := bundleCertificate(t, bundlePath)
	dropAccountCache(server)

	ctx := context.Background()
	setFlag := func(flagged bool) {
		t.Helper()
		bound, err := server.getAccountByCertSerial(ctx, peer.SerialNumber.String())
		require.NoError(t, err)
		require.NotNil(t, bound, "the issued certificate must be bound to an account")
		require.True(t, bound.RootScope)
		stored, err := server.loadAccountFromStore(ctx, bound.Username, bound.TenantID)
		require.NoError(t, err)
		require.NotNil(t, stored)
		stored.AllowSoftwareAuthenticator = flagged
		require.NoError(t, server.persistAccount(ctx, stored, "test"))
		dropAccountCache(server)
	}
	serve := func(method, path string, body []byte) *httptest.ResponseRecorder {
		t.Helper()
		req := requestWithTLSCert(method, path, peer)
		if body != nil {
			req.Body = io.NopCloser(bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		server.router.ServeHTTP(rec, req)
		return rec
	}

	setFlag(true)
	p := server.extractAdminPrincipal(requestWithTLSCert(http.MethodGet, "/api/v1/test", peer))
	require.NotNil(t, p)
	assert.True(t, p.RootAgent, "a flagged root-scope account's certificate principal is RootAgent")
	assert.False(t, p.ImplicitAdmin)
	assert.NotNil(t, p.Permissions)
	assert.Empty(t, p.Permissions)
	assert.True(t, p.AccountBound)
	assert.True(t, p.GlobalScope)
	assert.Equal(t, testRootTenantID, p.TenantID)
	require.True(t, cert.HasRootScopeMarker(peer), "the bundle was issued root-scoped")
	assert.True(t, p.RootScoped)
	assert.False(t, server.hasPermission(p, "rbac:create-role"))
	assert.False(t, server.hasPermission(p, "account:list"))
	assert.True(t, server.hasPermission(p, "module:approve"))
	// The marker gates read the principal, not the permission list: a root-scoped
	// certificate of a flagged account must not grant either marker.
	assert.False(t, principalMayAdministerController(p))
	assert.False(t, principalHasCertifiedRootScope(p))

	rec := serve(http.MethodGet, "/api/v1/accounts", nil)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "INSUFFICIENT_PERMISSIONS", errCode(t, rec.Body.Bytes()))
	require.NotNil(t, server.auditManager)
	require.NoError(t, server.auditManager.Flush(ctx))
	denied, err := server.auditManager.QueryEntries(ctx,
		&business.AuditFilter{Actions: []string{"authorization.root_agent_denied"}})
	require.NoError(t, err)
	require.Len(t, denied, 1, "the refusal is audited once")
	assert.Equal(t, business.AuditResultDenied, denied[0].Result)
	assert.Equal(t, p.ID, denied[0].UserID)
	assert.Equal(t, true, denied[0].Details[auditKeyRootScope])
	assert.Equal(t, reasonRootAgentPermissionNotAllowed, denied[0].Details[auditKeyReason])
	assert.Equal(t, "account:list", denied[0].Details["permission_id"])
	body, err := json.Marshal(map[string]string{"id": "agent-cert-tenant", "parent_id": testRootTenantID})
	require.NoError(t, err)
	rec = serve(http.MethodPost, "/api/v1/tenants", body)
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())

	// The keepalive re-check resolves the same principal.
	kept := server.principalFromAdminCert(ctx, peer, false)
	require.NotNil(t, kept)
	assert.True(t, kept.RootAgent)
	assert.False(t, kept.ImplicitAdmin)

	setFlag(false)
	p = server.extractAdminPrincipal(requestWithTLSCert(http.MethodGet, "/api/v1/test", peer))
	require.NotNil(t, p)
	assert.True(t, p.ImplicitAdmin, "a human root account's certificate keeps full admin")
	assert.False(t, p.RootAgent)
	assert.Nil(t, p.Permissions)
	assert.True(t, server.hasPermission(p, "rbac:create-role"))
	assert.True(t, principalMayAdministerController(p))
	assert.True(t, principalHasCertifiedRootScope(p))
	rec = serve(http.MethodGet, "/api/v1/accounts", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// rootAgentDenials returns the authorization.root_agent_denied events, read back
// through the audit manager.
func rootAgentDenials(t *testing.T, server *Server) []*business.AuditEntry {
	t.Helper()
	ctx := context.Background()
	require.NoError(t, server.auditManager.Flush(ctx))
	entries, err := server.auditManager.QueryEntries(ctx,
		&business.AuditFilter{Actions: []string{"authorization.root_agent_denied"}})
	require.NoError(t, err)
	return entries
}

func assertRootAgentRefusalDetails(t *testing.T, e *business.AuditEntry, reason string) {
	t.Helper()
	assert.Equal(t, business.AuditResultDenied, e.Result)
	assert.Contains(t, e.Details, auditKeySoftwareAuthenticator)
	assert.Equal(t, true, e.Details[auditKeyRootScope])
	assert.Equal(t, reason, e.Details[auditKeyReason])
	assert.NotEmpty(t, e.Details["method"])
	assert.NotEmpty(t, e.Details["request_path"])
}

// TestRootAgentRefusalAudit_AdminCertRecordsChannelAndSerial covers a root agent that
// came with an admin certificate: both refusals record the mtls channel and the
// certificate's serial.
func TestRootAgentRefusalAudit_AdminCertRecordsChannelAndSerial(t *testing.T) {
	t.Parallel()
	t.Run("permission outside the allowlist", func(t *testing.T) {
		f := newFlaggedAgent(t, "audit-cert-perm")
		peer := f.bindNewCert(t, "audit-cert-perm")

		rec := f.serve(http.MethodGet, "/api/v1/accounts", peer, nil)
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "INSUFFICIENT_PERMISSIONS", errCode(t, rec.Body.Bytes()))

		denied := rootAgentDenials(t, f.server)
		require.Len(t, denied, 1)
		e := denied[0]
		assert.Equal(t, "mtls", e.Details[auditKeyChannel])
		assert.Equal(t, peer.SerialNumber.String(), e.Details[auditKeyCertSerial])
		assert.Equal(t, "account:list", e.Details["permission_id"])
		assert.Equal(t, http.MethodGet, e.Details["method"])
		assertRootAgentRefusalDetails(t, e, reasonRootAgentPermissionNotAllowed)
	})

	t.Run("account write refused as ROOT_AGENT_LIMITED", func(t *testing.T) {
		f := newFlaggedAgent(t, "audit-cert-write")
		peer := f.bindNewCert(t, "audit-cert-write")
		p := f.server.extractAdminPrincipal(requestWithTLSCert(http.MethodGet, "/api/v1/test", peer))
		require.NotNil(t, p)
		require.True(t, p.RootAgent)

		rec := postAccount(t, f.server, p, AccountRequest{Username: "audit-cert-new", RootScope: true})
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, errCodeRootAgentLimited, errCode(t, rec.Body.Bytes()))

		denied := rootAgentDenials(t, f.server)
		require.Len(t, denied, 1)
		e := denied[0]
		assert.Equal(t, "mtls", e.Details[auditKeyChannel])
		assert.Equal(t, peer.SerialNumber.String(), e.Details[auditKeyCertSerial])
		assert.NotContains(t, e.Details, "permission_id")
		assert.Equal(t, http.MethodPost, e.Details["method"])
		assertRootAgentRefusalDetails(t, e, "root_agent_creates_root_scope")
	})
}

// TestRootAgentRefusalAudit_SessionRecordsChannelWithoutSerial covers a cfg Bearer
// session of a flagged account through the real router: both refusals record the
// cfg_bearer channel and no certificate serial.
func TestRootAgentRefusalAudit_SessionRecordsChannelWithoutSerial(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	bearer := f.agentBearer(t)

	rec := f.agentRequest(t, bearer, http.MethodGet, "/api/v1/accounts", "")
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "INSUFFICIENT_PERMISSIONS", errCode(t, rec.Body.Bytes()))

	rec = f.agentTappedRequest(t, bearer, http.MethodPost, "/api/v1/accounts",
		`{"username":"audit-session-root","root_scope":true}`, "account:create")
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, errCodeRootAgentLimited, errCode(t, rec.Body.Bytes()))

	denied := rootAgentDenials(t, f.server)
	require.Len(t, denied, 2)
	byReason := map[interface{}]*business.AuditEntry{}
	for _, e := range denied {
		assert.Equal(t, "cfg_bearer", e.Details[auditKeyChannel])
		assert.NotContains(t, e.Details, auditKeyCertSerial)
		byReason[e.Details[auditKeyReason]] = e
	}
	perm := byReason[reasonRootAgentPermissionNotAllowed]
	require.NotNil(t, perm)
	assert.Equal(t, "account:list", perm.Details["permission_id"])
	assertRootAgentRefusalDetails(t, perm, reasonRootAgentPermissionNotAllowed)
	write := byReason["root_agent_creates_root_scope"]
	require.NotNil(t, write)
	assert.NotContains(t, write.Details, "permission_id")
	assertRootAgentRefusalDetails(t, write, "root_agent_creates_root_scope")
}

func TestAuthChannelAuditName(t *testing.T) {
	for channel, want := range map[AuthChannel]string{
		AuthChannelUnknown:         "unknown",
		AuthChannelWebCookie:       "web_cookie",
		AuthChannelCfgBearer:       "cfg_bearer",
		AuthChannelMTLS:            "mtls",
		AuthChannelAPIKey:          "api_key",
		AuthChannelRelay:           "relay",
		AuthChannelAutomationGrant: "automation_grant",
		AuthChannel(99):            "unknown",
	} {
		assert.Equal(t, want, authChannelAuditName(channel), "channel %d", channel)
	}
}
