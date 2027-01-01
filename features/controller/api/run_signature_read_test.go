// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// Epic #6900: the run reads say who signed a person's run now and with which kind
// of signature. The run now goes through the real execute route over the run
// signature fixture; the read goes through the real GET /runs/{run_id} and GET
// /runs handlers.

// runReadFields are the fields of a run read this test checks, with presence.
type runReadFields struct {
	RunID         string  `json:"run_id"`
	CreatedBy     string  `json:"created_by"`
	SignatureKind *string `json:"signature_kind"`
	SignedBy      *string `json:"signed_by"`
}

// runIDOf is the run the finished execution started.
func runIDOf(t *testing.T, exec *workflow.WorkflowExecution) string {
	t.Helper()
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	runID, _ := exec.GetVariables()["run_id"].(string)
	require.NotEmpty(t, runID, "the execution names its run")
	return runID
}

// readRun is GET /runs/{run_id} of runID as a workflow reader of the run tenant.
func (f *runSigFixture) readRun(t *testing.T, runID string) runReadFields {
	t.Helper()
	reader := wfEditor("rsig-reader", publishTenant)
	rec := f.runRoute(t, reader, http.MethodGet, rwRunsRoute, runID, "read-scripts", "read", f.srv.handleGetRun)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var env struct {
		Data runReadFields `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
	require.Equal(t, runID, env.Data.RunID)
	return env.Data
}

// listedRun is runID as GET /runs lists it to a steward:read-scripts reader.
func (f *runSigFixture) listedRun(t *testing.T, runID string) runReadFields {
	t.Helper()
	reader := wfEditor("rsig-lister", publishTenant, "steward:read-scripts")
	rec := f.serve(t, reader, http.MethodGet, "/api/v1/runs", "/api/v1/runs", "", "",
		f.srv.requirePermission("steward", "read-scripts"), f.srv.handleListRuns)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var env struct {
		Data []runReadFields `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
	for _, r := range env.Data {
		if r.RunID == runID {
			return r
		}
	}
	require.Failf(t, "run not listed", "GET /runs does not list %s", runID)
	return runReadFields{}
}

func assertSignedRead(t *testing.T, got runReadFields, signer, kind string) {
	t.Helper()
	assert.Equal(t, signer, got.CreatedBy)
	require.NotNil(t, got.SignatureKind, "signature_kind is present")
	assert.Equal(t, kind, *got.SignatureKind)
	require.NotNil(t, got.SignedBy, "signed_by is present")
	assert.Equal(t, signer, *got.SignedBy, "the signer is the person who started the run")
}

func TestRunSignature_RunReadsNameTheSignerAndTheKind(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		sign func(f *runSigFixture, t *testing.T) *RunSignatureRequest
		kind string
	}{
		"certificate": {func(f *runSigFixture, t *testing.T) *RunSignatureRequest {
			return f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
		}, business.RunSignatureKindCertificate},
		"passkey": {func(f *runSigFixture, t *testing.T) *RunSignatureRequest {
			return f.webAuthnRequest(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
		}, business.RunSignatureKindPasskey},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRunSigFixture(t)
			runID := runIDOf(t, f.finished(t, f.runNow(t, f.tech, "1.0.0", "eu", tc.sign(f, t))))

			assertSignedRead(t, f.readRun(t, runID), f.tech.ID, tc.kind)
			assertSignedRead(t, f.listedRun(t, runID), f.tech.ID, tc.kind)
		})
	}
}

// A run that carries no person's signature (an API key's run now) reads with
// neither field.
func TestRunSignature_UnsignedRunReadsNeitherField(t *testing.T) {
	t.Parallel()
	f := newRunSigFixture(t)
	key, err := f.srv.generateEphemeralKey("rsig-read-key", []string{"workflow:execute"}, time.Hour, publishTenant)
	require.NoError(t, err)
	apiKey := &Principal{ID: key.ID, Name: "rsig-read-key", Channel: AuthChannelAPIKey, Assurance: session.AssuranceMachine,
		TenantID: publishTenant, Permissions: []string{"workflow:execute"}}
	runID := runIDOf(t, f.finished(t, f.executeWithTap(t, apiKey, f.name, f.runNowRequest(nil), false)))

	for name, got := range map[string]runReadFields{"GET /runs/{run_id}": f.readRun(t, runID), "GET /runs": f.listedRun(t, runID)} {
		assert.Nil(t, got.SignatureKind, "%s: no signature_kind", name)
		assert.Nil(t, got.SignedBy, "%s: no signed_by", name)
	}
}

// signerNameFor is signed_by_name of GET /runs/{run_id} as p reads it; nil when absent.
// Every reader gets signed_by, the account ID.
func (f *runSigFixture) signerNameFor(t *testing.T, p *Principal, runID string) *string {
	t.Helper()
	rec := f.runRoute(t, p, http.MethodGet, rwRunsRoute, runID, "read-scripts", "read", f.srv.handleGetRun)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var env struct {
		Data struct {
			SignedBy     string  `json:"signed_by"`
			SignedByName *string `json:"signed_by_name"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env))
	assert.Equal(t, f.tech.ID, env.Data.SignedBy, "the account id is sent to every reader of the run")
	return env.Data.SignedByName
}

// The signer's username goes only to a reader who could learn it without the run read:
// the signer, and a caller GET /accounts/{username} answers for that account. Every other
// reader of the same run gets the account ID alone.
func TestRunSignature_RunReadNamesTheSignerOnlyToWhoMayReadTheAccount(t *testing.T) {
	t.Parallel()
	f := newRunSigFixture(t)
	sig := f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
	runID := runIDOf(t, f.finished(t, f.runNow(t, f.tech, "1.0.0", "eu", sig)))
	const username = "chain-runner"
	reader := wfEditor("rsig-accounts", publishTenant, "account:get")

	self := wfEditor(f.tech.ID, publishTenant)
	require.NotContains(t, self.Permissions, "account:get")
	got := f.signerNameFor(t, self, runID)
	require.NotNil(t, got, "the signer reads their own name")
	assert.Equal(t, username, *got)

	got = f.signerNameFor(t, reader, runID)
	require.NotNil(t, got, "a reader with account:get in the signer's tenant")
	assert.Equal(t, username, *got)

	assert.Nil(t, f.signerNameFor(t, wfEditor("rsig-plain", publishTenant), runID), "no account:get")
	assert.Nil(t, f.signerNameFor(t, wfEditor("rsig-list", publishTenant, "account:list"), runID),
		"account:list alone does not pass the account read")

	// The signer's account moves to the parent tenant: the run stays in the reader's
	// tenant, the account does not.
	acct, err := f.srv.loadAccountByIDFresh(t.Context(), f.tech.ID)
	require.NoError(t, err)
	require.NotNil(t, acct)
	moved := *acct
	moved.TenantID = testRootTenantID
	require.NoError(t, f.srv.secretStore.DeleteSecret(t.Context(), accountStorageTenant(acct.TenantID)+"/"+accountStoreKey(acct.Username)))
	require.NoError(t, f.srv.persistAccount(t.Context(), &moved, "test"))
	stored, err := f.srv.loadAccountByIDFresh(t.Context(), f.tech.ID)
	require.NoError(t, err)
	require.NotNil(t, stored, "the account still exists")
	require.Equal(t, testRootTenantID, stored.TenantID)
	assert.Nil(t, f.signerNameFor(t, reader, runID), "the signer's account is in a tenant above the reader's")

	// A root-scope account is in no tenant's subtree.
	require.False(t, f.srv.accountReadableBy(withPrincipal(httptest.NewRequest(http.MethodGet, "/api/v1/runs/x", nil), reader),
		&account{ID: "root-1", Username: "root-1", RootScope: true}, "GET /api/v1/runs/{run_id}"))
}

// A deleted account is not named, and the run read still answers.
func TestRunSignature_RunReadOfADeletedSignerHasTheIDOnly(t *testing.T) {
	t.Parallel()
	f := newRunSigFixture(t)
	sig := f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
	runID := runIDOf(t, f.finished(t, f.runNow(t, f.tech, "1.0.0", "eu", sig)))
	acct, err := f.srv.loadAccountByIDFresh(t.Context(), f.tech.ID)
	require.NoError(t, err)
	require.NoError(t, f.srv.secretStore.DeleteSecret(t.Context(), accountStorageTenant(acct.TenantID)+"/"+accountStoreKey(acct.Username)))

	assertNotNamed := func(node string) {
		t.Helper()
		assert.Nil(t, f.signerNameFor(t, wfEditor("rsig-accounts", publishTenant, "account:get"), runID), node)
		assert.Nil(t, f.signerNameFor(t, wfEditor(f.tech.ID, publishTenant), runID), "%s: also for the signer's own ID", node)
	}
	f.srv.mu.Lock()
	f.srv.accounts[acct.Username] = acct
	f.srv.mu.Unlock()
	assertNotNamed("a node that still caches the account")

	f.srv.mu.Lock()
	delete(f.srv.accounts, acct.Username) // as the account delete does
	f.srv.mu.Unlock()
	assertNotNamed("the node that deleted the account")
}

// A root-scope caller learns the name of a client tenant's account only inside a crossing
// for that tenant, as the account read decides it.
func TestAccountReadableBy_RootCallerNeedsACrossing(t *testing.T) {
	srv := setupRoleConfigServer(t)
	prepareSelectedTenantServer(t, srv)
	const route = "GET /api/v1/runs/{run_id}"
	root := rootScopedPrincipal("root-operator-name")
	client := &account{ID: "acct-client", Username: "client-tech", TenantID: "msp-sel"}
	readable := func(acct *account) bool {
		return srv.accountReadableBy(requestAsPrincipal(t, http.MethodGet, "/api/v1/runs/x", "", root, nil), acct, route)
	}

	assert.False(t, readable(client), "no crossing")
	assert.True(t, readable(&account{ID: "acct-root", Username: "root-op", RootScope: true}), "a root-scope account is root's own")
	grantSelectedTenantCrossing(t, srv, root.ID)
	assert.True(t, readable(client), "inside a crossing")
}

// A tenant that raised the assurance of the account read raises it for the name too.
func TestMayReadAccountsNow_FollowsTheAccountReadsGate(t *testing.T) {
	t.Parallel()
	f := newRunSigFixture(t)
	r := func(p *Principal) *http.Request {
		return withPrincipal(httptest.NewRequest(http.MethodGet, "/api/v1/runs/x", nil), p)
	}
	basic := wfEditor("rsig-basic", publishTenant, "account:get")
	basic.Assurance = session.AssuranceBasic
	strong := wfEditor("rsig-strong", publishTenant, "account:get")
	require.True(t, f.srv.mayReadAccountsNow(r(basic), basic), "no floor by default")

	policies := newTestAssurancePolicyStore()
	f.srv.SetAssurancePolicyStore(policies)
	level := int(session.AssuranceStrong)
	setOverride := func(o business.AssurancePolicyOverride) {
		require.NoError(t, policies.SetPolicy(t.Context(), &business.AssurancePolicy{TenantID: publishTenant,
			Overrides: []business.AssurancePolicyOverride{o}}))
	}
	setOverride(business.AssurancePolicyOverride{PermissionID: "account:get", MinOverride: &level})
	assert.False(t, f.srv.mayReadAccountsNow(r(basic), basic), "below the tenant's floor")
	assert.True(t, f.srv.mayReadAccountsNow(r(strong), strong))

	setOverride(business.AssurancePolicyOverride{PermissionID: "account:get", MinOverride: &level, RequireUserPresence: true})
	assert.False(t, f.srv.mayReadAccountsNow(r(strong), strong), "the account read asks for a tap, a run read has none")

	f.srv.SetAssurancePolicyStore(errorAssurancePolicyStore{})
	assert.False(t, f.srv.mayReadAccountsNow(r(strong), strong), "a requirement that cannot be read withholds the name")
}
