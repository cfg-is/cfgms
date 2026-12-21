// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package api

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/cert"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Issue #7215: an X.509 operator proof whose certificate is bound to a root agent account
// (rootAgentSession) is refused unless controller.cfg sets
// webauthn.allow_software_authenticators.root_agent_x509_operator_proof. These tests drive
// POST /api/v1/runs/command through the real handler as the principal the root agent's own
// admin certificate resolves to, with every certificate issued by the real certificate
// manager.

// rootAgentX509Fixture is a run server holding one root agent account with a bound admin
// certificate, the principal that certificate authenticates as and a steward the account
// may target.
type rootAgentX509Fixture struct {
	agent     flaggedAgent
	queue     *scriptmodule.ExecutionQueue
	principal *Principal
	peer      *x509.Certificate // the admin certificate bound to the account
	stewardID string
}

func newRootAgentX509Fixture(t *testing.T, username string) rootAgentX509Fixture {
	t.Helper()
	server, _, queue := setupRunServer(t, nil)
	agent := flaggedAgent{server: server, acct: storeRootAccount(t, server, username, true)}
	require.True(t, rootAgentSession(agent.acct), "the fixture account is a root agent account")
	peer := agent.bindNewCert(t, username)

	principal := server.extractAdminPrincipal(requestWithTLSCert(http.MethodPost, "/api/v1/runs/command", peer))
	require.NotNil(t, principal)
	require.True(t, principal.RootAgent, "the admin certificate resolves to a limited root agent principal")
	require.True(t, principal.AccountBound)
	require.Equal(t, agent.acct.ID, principal.ID)

	const stewardID = "steward-root-agent"
	server.fleetQuery = &staticRunFleetQuery{results: []fleet.StewardResult{{ID: stewardID, TenantID: principal.TenantID}}}
	return rootAgentX509Fixture{agent: agent, queue: queue, principal: principal, peer: peer, stewardID: stewardID}
}

// mintBoundSigningCert issues a payload-signing certificate bound to the root agent account,
// the shape handleRequestSigningCredential issues.
func (f rootAgentX509Fixture) mintBoundSigningCert(t *testing.T) *x509.Certificate {
	t.Helper()
	issued, err := f.agent.server.certManager.GenerateClientCertificate(&cert.ClientCertConfig{
		CommonName: "root-agent-operator", ClientID: "root-agent-operator", ValidityDays: 1, KeySize: 2048,
		TemplateModifier: boundSigningMarker(f.agent.acct.ID),
	})
	require.NoError(t, err)
	parsed, err := cert.ParseCertificateFromPEM(issued.CertificatePEM)
	require.NoError(t, err)
	return parsed
}

func runCommandBody(stewardID string, fields map[string]interface{}) map[string]interface{} {
	return withEnvelopeFields(map[string]interface{}{
		"target":  "id:" + stewardID,
		"content": base64.StdEncoding.EncodeToString([]byte(bindingContent)),
		"shell":   "bash",
	}, fields)
}

// dispatch signs a run-command envelope with a payload-signing certificate bound to the root
// agent account and posts it as the account's admin-certificate principal.
func (f rootAgentX509Fixture) dispatch(t *testing.T) (*httptest.ResponseRecorder, string) {
	t.Helper()
	fields := signedOperatorEnvelopeFields(t, f.agent.server, f.agent.acct.ID, []byte(bindingContent), "bash", []string{f.stewardID})
	return postRunCommand(t, f.agent.server, f.principal, runCommandBody(f.stewardID, fields)), certSerial(t, fields)
}

// [REQUIRED TEST] With the setting off (the default), the binding check refuses a proof whose
// certificate is bound to a root agent account with the fixed root agent reason, and the
// run-command dispatch that carried it fails with the generic operator-signature refusal and
// queues nothing. The refusal is audited through the binding-refusal path, naming the account
// and the reason.
func TestPostRunCommand_X509RootAgentProofRefusedByDefault(t *testing.T) {
	f := newRootAgentX509Fixture(t, "agent-x509-default")
	require.False(t, f.agent.server.SoftwareAuthenticatorRootAgentX509OperatorProof(), "the setting is off by default")

	t.Run("verifyOperatorCertificateBinding refuses with the root agent reason", func(t *testing.T) {
		signing := f.mintBoundSigningCert(t)
		err := f.agent.server.verifyOperatorCertificateBinding(ctxWithPrincipal(f.principal), signing)
		require.Error(t, err)
		var bindingErr *operatorCertBindingError
		require.ErrorAs(t, err, &bindingErr)
		assert.Equal(t, reasonRootAgentX509OperatorProof, operatorCertBindingReason(err))
	})

	t.Run("the dispatch is refused with the generic error and audited", func(t *testing.T) {
		rec, serial := f.dispatch(t)
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "invalid operator signature")
		assert.Contains(t, rec.Body.String(), "INVALID_SIGNATURE")
		assert.NotContains(t, rec.Body.String(), "root agent", "the client is not told why the proof failed")
		assert.Empty(t, f.queue.PeekForDevice(f.stewardID), "a refused proof must not queue anything")

		audits := auditEntriesByAction(t, f.agent.server, "operator_payload.dispatch")
		require.Len(t, audits, 1, "the refusal is audited once")
		denied := audits[0]
		assert.Equal(t, business.AuditResultDenied, denied.Result)
		assert.Equal(t, f.agent.acct.ID, denied.UserID, "the audit names the root agent account")
		assert.Equal(t, serial, denied.ResourceID, "the audit names the signing certificate serial")
		assert.Equal(t, reasonRootAgentX509OperatorProof, denied.Details["rejection_reason"])
	})
}

// [REQUIRED TEST] With the setting on, the same proof is accepted, and the account still holds
// only rootAgentPermissions: a permission outside that set is refused with 403.
func TestPostRunCommand_X509RootAgentProofAcceptedWhenSettingOn(t *testing.T) {
	f := newRootAgentX509Fixture(t, "agent-x509-on")
	f.agent.server.SetSoftwareAuthenticatorRootAgentX509OperatorProof(true)

	signing := f.mintBoundSigningCert(t)
	require.NoError(t, f.agent.server.verifyOperatorCertificateBinding(ctxWithPrincipal(f.principal), signing))

	rec, serial := f.dispatch(t)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.NotEmpty(t, f.queue.PeekForDevice(f.stewardID), "the accepted proof is dispatched")
	audits := auditEntriesByAction(t, f.agent.server, "operator_payload.dispatch")
	require.Len(t, audits, 1)
	assert.Equal(t, business.AuditResultSuccess, audits[0].Result)
	assert.Equal(t, f.agent.acct.ID, audits[0].UserID)
	assert.Equal(t, serial, audits[0].ResourceID)

	// The setting widens nothing else: the same certificate still holds only the root agent set.
	require.False(t, rootAgentPermitted("account:list"), "account:list is outside rootAgentPermissions")
	rec = f.agent.serve(http.MethodGet, "/api/v1/accounts", f.peer, nil)
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	denials := rootAgentDenials(t, f.agent.server)
	require.Len(t, denials, 1, "the 403 is the root agent limit, not another refusal")
	assertRootAgentRefusalDetails(t, denials[0], reasonRootAgentPermissionNotAllowed)
	assert.Equal(t, f.agent.acct.ID, denials[0].UserID)
}

// [REQUIRED TEST] With the setting off, an X.509 operator proof of an account that is not a root
// agent account is accepted exactly as before: a tenant account holding the grant, and a root
// account that does not carry the software-authenticator flag.
func TestPostRunCommand_X509ProofOfNonRootAgentAccountUnchanged(t *testing.T) {
	t.Run("tenant account holding the grant", func(t *testing.T) {
		stewards := []fleet.StewardResult{{ID: "steward-1", TenantID: "test-tenant"}}
		server, _, queue := setupRunServer(t, stewards)
		require.False(t, server.SoftwareAuthenticatorRootAgentX509OperatorProof())
		p := bindingPrincipal("acct-tenant-operator")
		fields := signedOperatorEnvelopeFields(t, server, p.ID, []byte(bindingContent), "bash", []string{"steward-1"})

		rec := postRunCommand(t, server, p, commandBodyWith(fields))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.NotEmpty(t, queue.PeekForDevice("steward-1"))
		audits := dispatchAudits(t, server)
		require.Len(t, audits, 1)
		assert.Equal(t, business.AuditResultSuccess, audits[0].Result)
	})

	t.Run("tenant account carrying the software-authenticator flag", func(t *testing.T) {
		stewards := []fleet.StewardResult{{ID: "steward-1", TenantID: "test-tenant"}}
		server, _, queue := setupRunServer(t, stewards)
		p := bindingPrincipal("acct-tenant-agent")
		acct := seedOperatorAccount(t, server, p.ID, true)
		acct.AllowSoftwareAuthenticator = true
		require.NoError(t, server.persistAccount(context.Background(), acct, "test"))
		server.cacheAccount(acct)
		require.False(t, rootAgentSession(acct), "a tenant-scoped account is not a root agent account")
		fields := signedOperatorEnvelopeFields(t, server, p.ID, []byte(bindingContent), "bash", []string{"steward-1"})

		rec := postRunCommand(t, server, p, commandBodyWith(fields))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.NotEmpty(t, queue.PeekForDevice("steward-1"))
	})

	t.Run("root account without the flag", func(t *testing.T) {
		server, _, queue := setupRunServer(t, nil)
		require.False(t, server.SoftwareAuthenticatorRootAgentX509OperatorProof())
		agent := flaggedAgent{server: server, acct: storeRootAccount(t, server, "root-admin-x509", false)}
		require.False(t, rootAgentSession(agent.acct))
		peer := agent.bindNewCert(t, "root-admin-x509")
		principal := server.extractAdminPrincipal(requestWithTLSCert(http.MethodPost, "/api/v1/runs/command", peer))
		require.NotNil(t, principal)
		require.False(t, principal.RootAgent)
		server.fleetQuery = &staticRunFleetQuery{results: []fleet.StewardResult{{ID: "steward-root", TenantID: principal.TenantID}}}

		fields := signedOperatorEnvelopeFields(t, server, agent.acct.ID, []byte(bindingContent), "bash", []string{"steward-root"})
		rec := postRunCommand(t, server, principal, runCommandBody("steward-root", fields))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.NotEmpty(t, queue.PeekForDevice("steward-root"))
	})
}
