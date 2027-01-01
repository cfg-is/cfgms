// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	configsignature "github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// Epic #6900: a person's signature over one run now of a library script. These
// tests drive the real sign begin route and the real execute route of
// script-run-<id> over the run now fixture (real library, engine, script step, run
// manager, queue and dispatcher), with the caller's passkey and operator
// certificate generated in the test.

const rsigScriptID = "greet"

type runSigFixture struct {
	*runWorkflowFixture
	name   string
	priv   *ecdsa.PrivateKey
	credID []byte
	// signer signs as an operator certificate bound to the tech's account.
	signer   *configsignature.ConfigSigner
	certPEM  string
	targets  []string
	selector string
}

func newRunSigFixture(t *testing.T) *runSigFixture {
	t.Helper()
	f := newRunWorkflowFixture(t)
	srv := f.srv
	srv.workflowHandler.runSignatures = srv // as SetWorkflowHandler wires it
	if srv.certManager == nil {
		srv.certManager = newTLSTestCertManager(t)
	}
	ensureSharedSigningCertificate(t, srv.certManager)
	// The run step reads each target's operator roster manifest for a WebAuthn run.
	f.steps.SetOperatorManifestLookup(srv.BuildWebAuthnManifestForSteward)

	priv, pub := generateSyntheticCredential(t)
	credID := []byte("run-sig-cred")
	injectSignCredential(t, srv, "chain-runner", credID, pub, 0)
	acct, err := srv.getAccount(context.Background(), "chain-runner")
	require.NoError(t, err)
	acct.Permissions = append(acct.Permissions, OperatorPayloadSignGrant)
	require.NoError(t, srv.persistAccount(context.Background(), acct, "test"))
	srv.cacheAccount(acct)

	operator := issueTestOperatorCert(t, srv.certManager, &cert.ClientCertConfig{
		CommonName: "run-sig-operator", ValidityDays: 1, ClientID: "run-sig-operator",
		TemplateModifier: boundSigningMarker(f.tech.ID),
	})
	signer, err := configsignature.NewSigner(&configsignature.SignerConfig{
		PrivateKeyPEM: operator.PrivateKeyPEM, CertificatePEM: operator.CertificatePEM,
	})
	require.NoError(t, err)

	rf := &runSigFixture{runWorkflowFixture: f, name: workflow.ScriptRunWorkflowName(rsigScriptID), priv: priv, credID: credID,
		signer: signer, certPEM: string(operator.CertificatePEM), targets: []string{f.device}, selector: "id:" + f.device}
	rf.publishGreet(t, "1.0.0", "#!/bin/bash\necho \"zone=$CFGMS_PARAM_ZONE level=$CFGMS_PARAM_LEVEL\"\n")
	return rf
}

// publishGreet publishes version of a script with no DNA-bound parameter: zone
// (required) and level (default "low").
func (f *runSigFixture) publishGreet(t *testing.T, version, content string) {
	t.Helper()
	body, err := json.Marshal(script.PublishInput{
		Metadata: script.PublishMetadata{ID: rsigScriptID, Name: "Greet", Version: version, Platform: []string{"linux"},
			Shell: script.ShellBash, Parameters: []script.ScriptParameter{
				{Name: "zone", Type: "string", Required: true},
				{Name: "level", Type: "string", Default: "low"},
			}},
		Content: content,
	})
	require.NoError(t, err)
	rec := f.serve(t, f.person, http.MethodPost, "/api/v1/scripts", "/api/v1/scripts", string(body), "script:publish",
		f.srv.requirePermission("script", "publish"), f.srv.handlePublishScript)
	require.Contains(t, []int{http.StatusCreated, http.StatusOK}, rec.Code, rec.Body.String())
}

// signedContent is the content a person signs for a run of version with zone: the
// script id, the SHA-256 of the stored version's bytes, its interpreter, and the
// literal value plus the static default.
func (f *runSigFixture) signedContent(t *testing.T, version, zone string) []byte {
	t.Helper()
	vs, err := f.f.library.GetForTenant(publishTenant, rsigScriptID, version)
	require.NoError(t, err)
	sum := sha256.Sum256([]byte(vs.Content))
	content, err := operatorpayload.LibraryRunContent(operatorpayload.LibraryRun{
		ScriptID: rsigScriptID, ScriptSHA256: hex.EncodeToString(sum[:]), Shell: "bash",
		Parameters: map[string]string{"zone": zone, "level": "low"},
	})
	require.NoError(t, err)
	return content
}

func runSigNonce(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}

// envelope is the envelope over content for the fixture's targets.
func (f *runSigFixture) envelope(content []byte) operatorpayload.Envelope {
	return operatorpayload.Envelope{Content: content, Shell: operatorpayload.LibraryRunShell, Targets: f.targets,
		ExpiresAt: time.Now().Add(4 * time.Minute).UTC().Truncate(time.Second)}
}

func (f *runSigFixture) x509Request(t *testing.T, env operatorpayload.Envelope) *RunSignatureRequest {
	t.Helper()
	if env.Nonce == "" {
		env.Nonce = runSigNonce(t)
	}
	canonical, err := operatorpayload.CanonicalBytes(env)
	require.NoError(t, err)
	sig, err := f.signer.Sign(canonical)
	require.NoError(t, err)
	return &RunSignatureRequest{Targets: env.Targets, Nonce: env.Nonce, ExpiresAt: env.ExpiresAt.Format(time.RFC3339),
		OperatorProof: OperatorProof{X509: &OperatorX509Proof{Algorithm: string(sig.Algorithm), Value: sig.Signature, PublicKey: f.certPEM}}}
}

func (f *runSigFixture) webAuthnRequest(t *testing.T, env operatorpayload.Envelope) *RunSignatureRequest {
	t.Helper()
	if env.Nonce == "" {
		env.Nonce = runSigNonce(t)
	}
	hash, err := operatorpayload.ChallengeHash(env)
	require.NoError(t, err)
	return &RunSignatureRequest{Targets: env.Targets, Nonce: env.Nonce, ExpiresAt: env.ExpiresAt.Format(time.RFC3339),
		OperatorProof: OperatorProof{WebAuthn: actionProof(t, f.priv, f.credID, hash)}}
}

// runNow posts the run now of version with zone as p, with sig as its run_signature.
func (f *runSigFixture) runNow(t *testing.T, p *Principal, version, zone string, sig *RunSignatureRequest) *httptest.ResponseRecorder {
	t.Helper()
	return f.executeReq(t, p, f.name, "", ExecuteWorkflowRequest{Version: version,
		Inputs: map[string]interface{}{"targets": f.selector, "param_zone": zone}, RunSignature: sig})
}

// queuedSignature returns the person's run signature the device's queued entry records.
func (f *runSigFixture) queuedSignature(t *testing.T) *script.PersonRunSignature {
	t.Helper()
	queued := f.queue.PeekForDevice(f.device)
	require.Len(t, queued, 1)
	sig, ok := queued[0].PersonRunSignature()
	require.True(t, ok, "the entry records the person's run signature")
	return sig
}

func TestRunSignature_X509RunNowCarriesTheSignatureToTheQueue(t *testing.T) {
	t.Parallel()
	f := newRunSigFixture(t)
	env := f.envelope(f.signedContent(t, "1.0.0", "eu"))
	req := f.x509Request(t, env)

	exec := f.finished(t, f.runNow(t, f.tech, "1.0.0", "eu", req))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())

	sig := f.queuedSignature(t)
	assert.Equal(t, rsigScriptID, sig.ScriptID)
	assert.Equal(t, "bash", sig.Shell)
	assert.Equal(t, map[string]string{"zone": "eu", "level": "low"}, sig.Parameters)
	assert.Equal(t, f.targets, sig.Targets)
	assert.Equal(t, req.Nonce, sig.Nonce)
	assert.True(t, env.ExpiresAt.Equal(sig.ExpiresAt))
	assert.Equal(t, req.X509.Value, sig.Value)
	assert.Equal(t, f.certPEM, sig.PublicKey)
	assert.False(t, sig.DNABound)

	// The run's origin records the verified signature; the queue entry's origin does not.
	require.NotNil(t, exec.Record)
	origin, named := exec.Record.RunOrigin()
	require.True(t, named)
	require.NotNil(t, origin.RunSignature)
	assert.Equal(t, req.Nonce, origin.RunSignature.Nonce)
	queued := f.queue.PeekForDevice(f.device)
	assert.NotContains(t, queued[0].Metadata[script.MetaRunOrigin], "run_signature")
}

func TestRunSignature_WebAuthnRunNowCarriesTheSignatureAndManifest(t *testing.T) {
	t.Parallel()
	f := newRunSigFixture(t)
	req := f.webAuthnRequest(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))

	exec := f.finished(t, f.runNow(t, f.tech, "1.0.0", "eu", req))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())

	sig := f.queuedSignature(t)
	assert.True(t, sig.IsWebAuthn())
	assert.NotEmpty(t, sig.WebAuthnSignature)
	assert.NotEmpty(t, sig.WebAuthnManifest, "the steward's roster manifest travels with a WebAuthn run")
	assert.Empty(t, sig.Value)
}

// executeWithTap posts req to the execute route of workflow name as p, through the
// real workflow:execute gate, with a presence token when tap is true, and with req's
// run signature only (nothing is added).
func (f *runSigFixture) executeWithTap(t *testing.T, p *Principal, name string, req ExecuteWorkflowRequest, tap bool) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(req)
	require.NoError(t, err)
	perm := ""
	if tap {
		perm = "workflow:execute"
	}
	return f.serve(t, p, http.MethodPost, rwExecRoute, "/api/v1/workflows/"+name+"/execute", string(body), perm,
		f.srv.requirePermission("workflow", "execute"), f.srv.workflowHandler.handleExecuteWorkflow)
}

// runNowRequest is the run now of version 1.0.0 with zone eu, carrying sig.
func (f *runSigFixture) runNowRequest(sig *RunSignatureRequest) ExecuteWorkflowRequest {
	return ExecuteWorkflowRequest{Version: "1.0.0", Inputs: map[string]interface{}{"targets": f.selector, "param_zone": "eu"},
		RunSignature: sig}
}

// A person's run now of a library script requires the person's run signature: without
// one it is refused 400 RUN_SIGNATURE_REQUIRED and nothing starts, whether or not the
// request carries a presence tap (a tap never stands in for the signature).
func TestRunSignature_PersonRunNowRequiresOne(t *testing.T) {
	t.Parallel()
	for name, tap := range map[string]bool{"without a presence tap": false, "with a presence tap": true} {
		t.Run(name, func(t *testing.T) {
			f := newRunSigFixture(t)
			rec := f.executeWithTap(t, f.tech, f.name, f.runNowRequest(nil), tap)
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Equal(t, errCodeRunSignatureRequired, rwCode(t, rec))
			f.assertNothingStarted(t)
		})
	}
}

// The person's run signature is the run's one tap: a run now that carries a valid
// one and no presence token starts, and the signature reaches the queue.
func TestRunSignature_IsTheOneTap(t *testing.T) {
	t.Parallel()
	f := newRunSigFixture(t)
	req := f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
	exec := f.finished(t, f.executeWithTap(t, f.tech, f.name, f.runNowRequest(req), false))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	assert.Equal(t, req.Nonce, f.queuedSignature(t).Nonce)
}

// The presence tap is lifted only for a person's run now of a library script. Any
// other workflow's execute still demands it from a person, and carries no signature.
func TestRunSignature_OrdinaryWorkflowExecuteStillDemandsPresence(t *testing.T) {
	t.Parallel()
	f := newRunSigFixture(t)
	f.f.seed(t, "1.0.0")
	rec := f.executeWithTap(t, f.tech, "publish-wf", ExecuteWorkflowRequest{}, false)
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `presence="required"`)
	assert.Contains(t, rec.Body.String(), "presence_required")

	rec = f.executeWithTap(t, f.tech, "publish-wf", ExecuteWorkflowRequest{}, true)
	assert.NotEqual(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.NotContains(t, rec.Body.String(), errCodeRunSignatureRequired)
}

// A principal that is not a person keeps what it had: an API key runs a library
// script now with no tap and no signature, and records none; an account-bound
// principal on a channel that is not a person's (no signature can be required of
// it) still needs the tap.
func TestRunSignature_MachineAndOtherChannelsUnchanged(t *testing.T) {
	t.Parallel()
	t.Run("an API key", func(t *testing.T) {
		f := newRunSigFixture(t)
		key, err := f.srv.generateEphemeralKey("rsig-key", []string{"workflow:execute"}, time.Hour, publishTenant)
		require.NoError(t, err)
		apiKey := &Principal{ID: key.ID, Name: "rsig-key", Channel: AuthChannelAPIKey, Assurance: session.AssuranceMachine,
			TenantID: publishTenant, Permissions: []string{"workflow:execute"}}
		exec := f.finished(t, f.executeWithTap(t, apiKey, f.name, f.runNowRequest(nil), false))
		require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
		queued := f.queue.PeekForDevice(f.device)
		require.Len(t, queued, 1)
		_, signed := queued[0].PersonRunSignature()
		assert.False(t, signed)
	})
	t.Run("an account-bound principal on an automation grant channel", func(t *testing.T) {
		f := newRunSigFixture(t)
		p := *f.tech
		p.Channel = AuthChannelAutomationGrant
		rec := f.executeWithTap(t, &p, f.name, f.runNowRequest(nil), false)
		require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
		assert.Contains(t, rec.Header().Get("WWW-Authenticate"), `presence="required"`)
		f.assertNothingStarted(t)
	})
}

// The lifted tap is bound to the route and the policy: a route the requirement does
// not list, a workflow that is not a script-run workflow and a principal that is not
// a person keep the tap, and a tenant override that requires presence withdraws it
// (the run then needs both the tap and the signature).
func TestSignedRunExemptForRequest(t *testing.T) {
	req := permissionAssurance["workflow:execute"]
	person := &Principal{ID: "acct-1", AccountBound: true, Channel: AuthChannelCfgBearer}
	exempt := func(template, path string, p *Principal, r Requirement) bool {
		var got bool
		router := mux.NewRouter()
		router.HandleFunc(template, func(_ http.ResponseWriter, hr *http.Request) {
			got = signedRunExemptForRequest(hr, p, r)
		}).Methods(http.MethodPost)
		router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, path, nil))
		return got
	}
	assert.True(t, exempt("/api/v1/workflows/{id}/execute", "/api/v1/workflows/script-run-greet/execute", person, req))
	assert.False(t, exempt("/api/v1/workflows/{id}/execute", "/api/v1/workflows/patch/execute", person, req), "another workflow")
	assert.False(t, exempt("/api/v1/workflows/{id}/run", "/api/v1/workflows/script-run-greet/run", person, req), "another route")
	for name, p := range map[string]*Principal{
		"an API key":          {ID: "k", Channel: AuthChannelAPIKey},
		"a relay principal":   {ID: "r", AccountBound: true, Channel: AuthChannelRelay},
		"no principal at all": nil,
	} {
		assert.False(t, exempt("/api/v1/workflows/{id}/execute", "/api/v1/workflows/script-run-greet/execute", p, req), name)
	}
	// A principal on a person channel with no account must sign as well (the one
	// predicate personMustSignRun); it cannot, so the handler refuses its run now
	// whatever the presence check decided.
	for name, p := range map[string]*Principal{
		"an unbound admin certificate":      {ID: "a", Channel: AuthChannelMTLS},
		"a cfg session with no account":     {ID: "s", Channel: AuthChannelCfgBearer, ImplicitAdmin: true},
		"a web session with no account set": {ID: "w", Channel: AuthChannelWebCookie},
	} {
		assert.True(t, exempt("/api/v1/workflows/{id}/execute", "/api/v1/workflows/script-run-greet/execute", p, req), name)
		assert.True(t, personMustSignRun(p, "script-run-greet"), name)
		assert.False(t, isPerson(p), name+" cannot sign")
	}
	raised, _ := applyAssuranceOverrides(req, true, []business.AssurancePolicyOverride{
		{PermissionID: "workflow:execute", RequireUserPresence: true}}, "workflow:execute")
	assert.False(t, exempt("/api/v1/workflows/{id}/execute", "/api/v1/workflows/script-run-greet/execute", person, raised),
		"an override that requires presence withdraws it")
}

// Every signed-run route names a registered route once the workflow routes exist,
// and a stale one is reported.
func TestValidateSignedRunRoutes(t *testing.T) {
	requireSequential(t)
	srv := setupTestServer(t)
	assert.Error(t, srv.validateSignedRunRoutes(), "the workflow routes are not registered yet")
	srv.SetWorkflowHandler(NewWorkflowHandler(nil, nil, nil, logging.NewNoopLogger()))
	require.NoError(t, srv.validateSignedRunRoutes())

	saved := permissionAssurance["workflow:execute"]
	stale := saved
	stale.SignedRunRoutes = []string{"POST /api/v1/workflows/{id}/run-now"}
	permissionAssurance["workflow:execute"] = stale
	t.Cleanup(func() { permissionAssurance["workflow:execute"] = saved })
	assert.ErrorContains(t, srv.validateSignedRunRoutes(), "POST /api/v1/workflows/{id}/run-now")
}

// Every refusal is answered before anything starts.
func TestRunSignature_Refused(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		build  func(t *testing.T, f *runSigFixture) (*Principal, string, *RunSignatureRequest)
		status int
		code   string
	}{
		"another person's certificate": {func(t *testing.T, f *runSigFixture) (*Principal, string, *RunSignatureRequest) {
			other := issueTestOperatorCert(t, f.srv.certManager, &cert.ClientCertConfig{
				CommonName: "other", ValidityDays: 1, ClientID: "other", TemplateModifier: boundSigningMarker("someone-else"),
			})
			signer, err := configsignature.NewSigner(&configsignature.SignerConfig{PrivateKeyPEM: other.PrivateKeyPEM, CertificatePEM: other.CertificatePEM})
			require.NoError(t, err)
			env := f.envelope(f.signedContent(t, "1.0.0", "eu"))
			env.Nonce = runSigNonce(t)
			canonical, err := operatorpayload.CanonicalBytes(env)
			require.NoError(t, err)
			s, err := signer.Sign(canonical)
			require.NoError(t, err)
			return f.tech, "eu", &RunSignatureRequest{Targets: env.Targets, Nonce: env.Nonce, ExpiresAt: env.ExpiresAt.Format(time.RFC3339),
				OperatorProof: OperatorProof{X509: &OperatorX509Proof{Algorithm: string(s.Algorithm), Value: s.Signature, PublicKey: string(other.CertificatePEM)}}}
		}, http.StatusBadRequest, errCodeRunSignatureNotVerified},
		"another person's passkey": {func(t *testing.T, f *runSigFixture) (*Principal, string, *RunSignatureRequest) {
			priv, _ := generateSyntheticCredential(t)
			f.priv = priv
			return f.tech, "eu", f.webAuthnRequest(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
		}, http.StatusBadRequest, errCodeRunSignatureNotVerified},
		"a changed parameter value": {func(t *testing.T, f *runSigFixture) (*Principal, string, *RunSignatureRequest) {
			return f.tech, "us", f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
		}, http.StatusBadRequest, errCodeRunSignatureNotVerified},
		"another script version": {func(t *testing.T, f *runSigFixture) (*Principal, string, *RunSignatureRequest) {
			f.publishGreet(t, "1.1.0", "#!/bin/bash\necho other\n")
			return f.tech, "eu", f.x509Request(t, f.envelope(f.signedContent(t, "1.1.0", "eu")))
		}, http.StatusBadRequest, errCodeRunSignatureNotVerified},
		"other targets": {func(t *testing.T, f *runSigFixture) (*Principal, string, *RunSignatureRequest) {
			req := f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
			req.Targets = []string{"rw-dev-a"}
			return f.tech, "eu", req
		}, http.StatusBadRequest, errCodeRunSignatureNotVerified},
		"expired": {func(t *testing.T, f *runSigFixture) (*Principal, string, *RunSignatureRequest) {
			env := f.envelope(f.signedContent(t, "1.0.0", "eu"))
			env.ExpiresAt = time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
			return f.tech, "eu", f.x509Request(t, env)
		}, http.StatusBadRequest, errCodeRunSignatureExpired},
		"valid for more than five minutes": {func(t *testing.T, f *runSigFixture) (*Principal, string, *RunSignatureRequest) {
			env := f.envelope(f.signedContent(t, "1.0.0", "eu"))
			env.ExpiresAt = time.Now().Add(10 * time.Minute).UTC().Truncate(time.Second)
			return f.tech, "eu", f.x509Request(t, env)
		}, http.StatusBadRequest, errCodeRunSignatureExpired},
		"an execution context": {func(t *testing.T, f *runSigFixture) (*Principal, string, *RunSignatureRequest) {
			req := f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
			req.ExecutionContext = "logged_in_user"
			return f.tech, "eu", req
		}, http.StatusBadRequest, errCodeInvalidRunSignature},
		"both proofs": {func(t *testing.T, f *runSigFixture) (*Principal, string, *RunSignatureRequest) {
			env := f.envelope(f.signedContent(t, "1.0.0", "eu"))
			env.Nonce = runSigNonce(t)
			req := f.x509Request(t, env)
			req.WebAuthn = f.webAuthnRequest(t, env).WebAuthn
			return f.tech, "eu", req
		}, http.StatusBadRequest, errCodeInvalidRunSignature},
		"no nonce": {func(t *testing.T, f *runSigFixture) (*Principal, string, *RunSignatureRequest) {
			req := f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
			req.Nonce = ""
			return f.tech, "eu", req
		}, http.StatusBadRequest, errCodeInvalidRunSignature},
		"an API key caller": {func(t *testing.T, f *runSigFixture) (*Principal, string, *RunSignatureRequest) {
			p := *f.tech
			p.Channel = AuthChannelAPIKey
			return &p, "eu", f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
		}, http.StatusForbidden, errCodeRunSignatureNotAllowed},
		"a caller that is not a person's account": {func(t *testing.T, f *runSigFixture) (*Principal, string, *RunSignatureRequest) {
			p := *f.tech
			p.AccountBound = false
			return &p, "eu", f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
		}, http.StatusForbidden, errCodeRunSignatureNotAllowed},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRunSigFixture(t)
			p, zone, req := tc.build(t, f)
			rec := f.runNow(t, p, "1.0.0", zone, req)
			require.Equal(t, tc.status, rec.Code, rec.Body.String())
			assert.Equal(t, tc.code, rwCode(t, rec))
			f.assertNothingStarted(t)
		})
	}
}

// A nonce is single-use, durably: the second run now with the same signature is
// refused, and the claim is a stored record, not node memory.
func TestRunSignature_NonceUsedOnce(t *testing.T) {
	t.Parallel()
	f := newRunSigFixture(t)
	req := f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
	exec := f.finished(t, f.runNow(t, f.tech, "1.0.0", "eu", req))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())

	again := f.runNow(t, f.tech, "1.0.0", "eu", req)
	require.Equal(t, http.StatusConflict, again.Code, again.Body.String())
	assert.Equal(t, errCodeRunSignatureNonceUsed, rwCode(t, again))

	stored, err := f.cs.GetConfig(context.Background(), runSignatureNonceKey(req.Nonce))
	require.NoError(t, err)
	assert.NotNil(t, stored)
}

func TestRunSignature_ClaimPrunesExpiredNonces(t *testing.T) {
	t.Parallel()
	f := newRunSigFixture(t)
	ctx := context.Background()
	now := time.Now().UTC()
	claimed, err := claimRunSignatureNonce(ctx, f.cs, "old", now.Add(-time.Hour), now.Add(-time.Hour))
	require.NoError(t, err)
	require.True(t, claimed)
	claimed, err = claimRunSignatureNonce(ctx, f.cs, "new", now.Add(time.Minute), now)
	require.NoError(t, err)
	require.True(t, claimed)

	_, err = f.cs.GetConfig(ctx, runSignatureNonceKey("old"))
	assert.ErrorIs(t, err, cfgconfig.ErrConfigNotFound, "a record past retention is pruned")
	claimed, err = claimRunSignatureNonce(ctx, f.cs, "new", now.Add(time.Minute), now)
	require.NoError(t, err)
	assert.False(t, claimed)
}

// signBegin posts sign/begin as the tech with a web session.
func (f *runSigFixture) signBegin(t *testing.T, body OperatorPayloadSignBeginRequest) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	require.NoError(t, err)
	return doSignBegin(t, f.srv, f.tech, "sess-run-sig", bytes.NewReader(b))
}

// Sign begin with a library_run builds the content from the stored version: the
// envelope a person signs there is the one the execute route rebuilds, so the
// assertion over it starts the run.
func TestRunSignature_SignBeginBuildsTheLibraryRun(t *testing.T) {
	t.Parallel()
	f := newRunSigFixture(t)
	rec := f.signBegin(t, OperatorPayloadSignBeginRequest{Selector: f.selector,
		LibraryRun: &OperatorPayloadSignLibraryRun{ScriptID: rsigScriptID, Version: "1.0.0", Parameters: map[string]string{"zone": "eu"}}})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp struct {
		Data OperatorPayloadSignBeginResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	begin := resp.Data
	assert.Equal(t, operatorpayload.LibraryRunShell, begin.Envelope.Shell)
	assert.Equal(t, f.signedContent(t, "1.0.0", "eu"), begin.Envelope.Content)
	assert.Equal(t, f.targets, begin.Envelope.Targets)

	env := operatorpayload.Envelope{Content: begin.Envelope.Content, Shell: begin.Envelope.Shell, Targets: begin.Envelope.Targets,
		Nonce: begin.Envelope.Nonce, ExpiresAt: begin.Envelope.ExpiresAt}
	hash, err := operatorpayload.ChallengeHash(env)
	require.NoError(t, err)
	assert.Equal(t, hex.EncodeToString(hash[:]), begin.EnvelopeHash)

	exec := f.finished(t, f.runNow(t, f.tech, "1.0.0", "eu", f.webAuthnRequest(t, env)))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	assert.Equal(t, env.Nonce, f.queuedSignature(t).Nonce)
}

func TestRunSignature_SignBeginRefusals(t *testing.T) {
	t.Parallel()
	lr := func(id, version string, params map[string]string) *OperatorPayloadSignLibraryRun {
		return &OperatorPayloadSignLibraryRun{ScriptID: id, Version: version, Parameters: params}
	}
	cases := map[string]struct {
		req    OperatorPayloadSignBeginRequest
		status int
		code   string
	}{
		"the library run shell from the client": {OperatorPayloadSignBeginRequest{Content: []byte("x"), Shell: operatorpayload.LibraryRunShell},
			http.StatusBadRequest, "RESERVED_SHELL"},
		"content beside a library run": {OperatorPayloadSignBeginRequest{Content: []byte("x"), LibraryRun: lr(rsigScriptID, "1.0.0", nil)},
			http.StatusBadRequest, "INVALID_LIBRARY_RUN"},
		"an execution context": {OperatorPayloadSignBeginRequest{ExecutionContext: "system", LibraryRun: lr(rsigScriptID, "1.0.0", nil)},
			http.StatusBadRequest, "INVALID_EXECUTION_CONTEXT"},
		"no script id": {OperatorPayloadSignBeginRequest{LibraryRun: lr("", "1.0.0", nil)},
			http.StatusBadRequest, "INVALID_LIBRARY_RUN"},
		"an undeclared parameter": {OperatorPayloadSignBeginRequest{LibraryRun: lr(rsigScriptID, "1.0.0", map[string]string{"other": "x"})},
			http.StatusBadRequest, "INVALID_LIBRARY_RUN"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRunSigFixture(t)
			tc.req.Selector = f.selector
			rec := f.signBegin(t, tc.req)
			require.Equal(t, tc.status, rec.Code, rec.Body.String())
			assert.Equal(t, tc.code, errCode(t, rec.Body.Bytes()))
		})
	}
	t.Run("a caller without workflow:execute", func(t *testing.T) {
		f := newRunSigFixture(t)
		f.tech.Permissions = []string{OperatorPayloadSignGrant}
		rec := f.signBegin(t, OperatorPayloadSignBeginRequest{Selector: f.selector, LibraryRun: lr(rsigScriptID, "1.0.0", nil)})
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "INSUFFICIENT_PERMISSIONS", errCode(t, rec.Body.Bytes()))
	})
	t.Run("an unknown version is refused as run now refuses it", func(t *testing.T) {
		f := newRunSigFixture(t)
		rec := f.signBegin(t, OperatorPayloadSignBeginRequest{Selector: f.selector, LibraryRun: lr(rsigScriptID, "9.9.9", nil)})
		assert.GreaterOrEqual(t, rec.Code, 400, rec.Body.String())
		assert.Less(t, rec.Code, 500, rec.Body.String())
		run := f.runNow(t, f.tech, "9.9.9", "eu", nil)
		assert.Equal(t, run.Code, rec.Code, "the same refusal as the run now of that version")
	})
}

// Only a person's own run now may carry a run signature: an account-bound principal
// on a person channel (web cookie, cfg CLI Bearer, mTLS) running a library script's
// script-run workflow. Every other caller and run is refused 403
// RUN_SIGNATURE_NOT_ALLOWED before anything starts.
func TestRunSignature_OnlyAPersonsRunNowMayCarryOne(t *testing.T) {
	t.Parallel()
	withChannel := func(f *runSigFixture, c AuthChannel) *Principal {
		p := *f.tech
		p.Channel = c
		return &p
	}
	cases := map[string]func(t *testing.T, f *runSigFixture) *httptest.ResponseRecorder{
		"an ordinary workflow": func(t *testing.T, f *runSigFixture) *httptest.ResponseRecorder {
			f.f.seed(t, "1.0.0")
			return f.executeReq(t, f.tech, "publish-wf", "", ExecuteWorkflowRequest{
				RunSignature: f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))})
		},
		"a relay caller": func(t *testing.T, f *runSigFixture) *httptest.ResponseRecorder {
			return f.runNow(t, withChannel(f, AuthChannelRelay), "1.0.0", "eu", f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu"))))
		},
		"an account-bound principal with no channel": func(t *testing.T, f *runSigFixture) *httptest.ResponseRecorder {
			return f.runNow(t, withChannel(f, AuthChannelUnknown), "1.0.0", "eu", f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu"))))
		},
		"an automation grant caller": func(t *testing.T, f *runSigFixture) *httptest.ResponseRecorder {
			return f.runNow(t, withChannel(f, AuthChannelAutomationGrant), "1.0.0", "eu", f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu"))))
		},
		"an API key": func(t *testing.T, f *runSigFixture) *httptest.ResponseRecorder {
			return f.runNow(t, withChannel(f, AuthChannelAPIKey), "1.0.0", "eu", f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu"))))
		},
	}
	for name, run := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRunSigFixture(t)
			rec := run(t, f)
			require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			assert.Equal(t, errCodeRunSignatureNotAllowed, rwCode(t, rec))
			f.assertNothingStarted(t)
		})
	}
	// The person channels are the ones that carry one.
	for name, c := range map[string]AuthChannel{"cfg CLI Bearer": AuthChannelCfgBearer, "mTLS": AuthChannelMTLS, "web cookie": AuthChannelWebCookie} {
		t.Run("a person on "+name, func(t *testing.T) {
			f := newRunSigFixture(t)
			rec := f.runNow(t, withChannel(f, c), "1.0.0", "eu", f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu"))))
			exec := f.finished(t, rec)
			require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
			f.queuedSignature(t)
		})
	}
}

// A run through a share and a run of a fan-out never carry a run signature. Neither
// resolves a script version on the execute route today, so admitRunSignature is
// driven with the run it would be handed.
func TestRunSignature_SharedOrFanoutRunMayNotCarryOne(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*manualRun){
		"a shared run":    func(m *manualRun) { m.share = &workflow.WorkflowShare{} },
		"a fan-out's run": func(m *manualRun) { m.fanoutID = "fan-1" },
		"the run itself":  func(*manualRun) {},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRunSigFixture(t)
			vs, err := f.f.library.GetForTenant(publishTenant, rsigScriptID, "1.0.0")
			require.NoError(t, err)
			run := manualRun{scope: workflowRunScope{tenant: publishTenant}, vs: vs}
			mutate(&run)
			req := ExecuteWorkflowRequest{Inputs: map[string]interface{}{"param_zone": "eu"},
				RunSignature: f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))}
			rec := httptest.NewRecorder()
			r := withPrincipal(httptest.NewRequest(http.MethodPost, "/api/v1/workflows/"+f.name+"/execute", nil), f.tech)
			admitted := f.srv.workflowHandler.admitRunSignature(rec, r, f.tech, &run, &req)
			if name == "the run itself" {
				require.True(t, admitted, rec.Body.String())
				assert.NotNil(t, run.runSignature)
				return
			}
			assert.False(t, admitted)
			require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			assert.Equal(t, errCodeRunSignatureNotAllowed, rwCode(t, rec))
			assert.Nil(t, run.runSignature)
		})
	}
}

// The signed targets are held to the run tenant's target bound, as the inline run
// route holds its targets, for either proof: over the bound the run is refused 400
// BLAST_RADIUS_EXCEEDED after the proof verifies, and nothing starts.
func TestRunSignature_SignedTargetsHeldToTheTenantBound(t *testing.T) {
	t.Parallel()
	for name, proof := range map[string]func(f *runSigFixture, t *testing.T, env operatorpayload.Envelope) *RunSignatureRequest{
		"x509":     (*runSigFixture).x509Request,
		"webauthn": (*runSigFixture).webAuthnRequest,
	} {
		t.Run(name, func(t *testing.T) {
			f := newRunSigFixture(t)
			blast := newTestBlastRadiusPolicyStore()
			require.NoError(t, blast.SetPolicy(context.Background(), &business.BlastRadiusPolicy{TenantID: publishTenant, MaxTargets: ptrInt(1)}))
			f.srv.SetBlastRadiusPolicyStore(blast)
			f.targets = []string{f.device, "rw-dev-a"}

			req := proof(f, t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
			rec := f.runNow(t, f.tech, "1.0.0", "eu", req)
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Equal(t, errCodeBlastRadiusExceeded, rwCode(t, rec))
			f.assertNothingStarted(t)
			entries := auditEntriesByAction(t, f.srv, "operator_payload.dispatch")
			require.Len(t, entries, 1)
			requireKeyedPayloadDigest(t, f.srv, entries[0], f.signedContent(t, "1.0.0", "eu"))
			assert.NotContains(t, entries[0].Details, "payload_bytes", "left out for a library run")
			_, err := f.cs.GetConfig(context.Background(), runSignatureNonceKey(req.Nonce))
			assert.ErrorIs(t, err, cfgconfig.ErrConfigNotFound, "the refused signature's nonce is not claimed")

			// Within the bound the same signature starts the run.
			require.NoError(t, blast.SetPolicy(context.Background(), &business.BlastRadiusPolicy{TenantID: publishTenant, MaxTargets: ptrInt(2)}))
			exec := f.finished(t, f.runNow(t, f.tech, "1.0.0", "eu", req))
			require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
		})
	}
}

// Without a run signature verifier (production wires one in SetWorkflowHandler) a
// run signature is answered 503 and nothing starts.
func TestRunSignature_NoVerifierIsUnavailable(t *testing.T) {
	t.Parallel()
	f := newRunSigFixture(t)
	f.srv.workflowHandler.runSignatures = nil
	rec := f.runNow(t, f.tech, "1.0.0", "eu", f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu"))))
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	f.assertNothingStarted(t)
}

// noAtomicConfigStore is a config store that cannot make a create-if-absent atomic:
// it exposes neither a compare-and-swap nor a lock directory, as a store of a
// provider without either.
type noAtomicConfigStore struct{ cfgconfig.ConfigStore }

// A nonce claim that cannot be decided is answered 503 and nothing starts.
func TestRunSignature_NonceClaimFailureIsUnavailable(t *testing.T) {
	t.Parallel()
	f := newRunSigFixture(t)
	f.srv.workflowHandler.configStore = noAtomicConfigStore{f.cs}
	req := f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
	rec := f.runNow(t, f.tech, "1.0.0", "eu", req)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	f.assertNothingStarted(t)
	_, err := f.cs.GetConfig(context.Background(), runSignatureNonceKey(req.Nonce))
	assert.ErrorIs(t, err, cfgconfig.ErrConfigNotFound)
}

// SetWorkflowHandler, the production wiring, gives the handler the server as its run
// signature verifier.
func TestSetWorkflowHandler_WiresTheRunSignatureVerifier(t *testing.T) {
	server := setupTestServer(t)
	h := NewWorkflowHandler(nil, nil, nil, logging.NewNoopLogger())
	server.SetWorkflowHandler(h)
	require.NotNil(t, h.runSignatures, "a run now carrying a run signature would be answered 503")
	assert.Same(t, server, h.runSignatures.(*Server))
}

// envelopeAs posts body to the library-run envelope route as p, who is given
// operator-payload:sign, through its real gate.
func (f *runSigFixture) envelopeAs(t *testing.T, p *Principal, body OperatorPayloadSignBeginRequest) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	require.NoError(t, err)
	return f.serve(t, p, http.MethodPost, rwEnvelopeRoute, rwEnvelopeRoute, string(b), "",
		f.srv.requirePermission("operator-payload", "sign"), f.srv.handleLibraryRunEnvelope)
}

// signer is the fixture's tech holding operator-payload:sign.
func (f *runSigFixture) signerPrincipal() *Principal {
	p := *f.tech
	p.Permissions = append(append([]string(nil), f.tech.Permissions...), OperatorPayloadSignGrant)
	return &p
}

func envelopeOf(t *testing.T, rec *httptest.ResponseRecorder) operatorpayload.Envelope {
	t.Helper()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp struct {
		Data OperatorPayloadLibraryRunEnvelopeResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	e := resp.Data.Envelope
	return operatorpayload.Envelope{Content: e.Content, Shell: e.Shell, Targets: e.Targets, Nonce: e.Nonce,
		ExpiresAt: e.ExpiresAt, ExecutionContext: e.ExecutionContext}
}

// The library-run envelope is what a client signs locally with the person's
// operator certificate, with no WebAuthn ceremony: the content the execute route
// rebuilds, the targets the selector resolves, a fresh server nonce and an expiry.
// Signed, it starts the run with no presence tap, once.
func TestRunSignature_EnvelopeIsSignedLocallyAndRunsOnce(t *testing.T) {
	t.Parallel()
	f := newRunSigFixture(t)
	body := OperatorPayloadSignBeginRequest{Selector: f.selector,
		LibraryRun: &OperatorPayloadSignLibraryRun{ScriptID: rsigScriptID, Version: "1.0.0", Parameters: map[string]string{"zone": "eu"}}}
	env := envelopeOf(t, f.envelopeAs(t, f.signerPrincipal(), body))
	assert.Equal(t, operatorpayload.LibraryRunShell, env.Shell)
	assert.Equal(t, f.signedContent(t, "1.0.0", "eu"), env.Content)
	assert.Equal(t, f.targets, env.Targets)
	assert.Len(t, env.Nonce, 2*operatorPayloadSignNonceBytes)
	assert.True(t, env.ExpiresAt.After(time.Now()))
	assert.False(t, env.ExpiresAt.After(time.Now().Add(operatorpayload.ActionEnvelopeMaxTTL)))
	assert.Empty(t, env.ExecutionContext)
	assert.NotEqual(t, env.Nonce, envelopeOf(t, f.envelopeAs(t, f.signerPrincipal(), body)).Nonce, "every envelope has its own nonce")

	req := f.x509Request(t, env)
	exec := f.finished(t, f.executeWithTap(t, f.tech, f.name, f.runNowRequest(req), false))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	assert.Equal(t, env.Nonce, f.queuedSignature(t).Nonce)

	again := f.executeWithTap(t, f.tech, f.name, f.runNowRequest(req), false)
	require.Equal(t, http.StatusConflict, again.Code, again.Body.String())
	assert.Equal(t, errCodeRunSignatureNonceUsed, rwCode(t, again))
}

func TestRunSignature_EnvelopeRefusals(t *testing.T) {
	t.Parallel()
	lr := &OperatorPayloadSignLibraryRun{ScriptID: rsigScriptID, Version: "1.0.0", Parameters: map[string]string{"zone": "eu"}}
	cases := map[string]struct {
		req    OperatorPayloadSignBeginRequest
		status int
		code   string
	}{
		"no library run":          {OperatorPayloadSignBeginRequest{Content: []byte("x"), Shell: "bash"}, http.StatusBadRequest, "INVALID_LIBRARY_RUN"},
		"an empty body":           {OperatorPayloadSignBeginRequest{}, http.StatusBadRequest, "INVALID_LIBRARY_RUN"},
		"content beside one":      {OperatorPayloadSignBeginRequest{Content: []byte("x"), LibraryRun: lr}, http.StatusBadRequest, "INVALID_LIBRARY_RUN"},
		"an execution context":    {OperatorPayloadSignBeginRequest{ExecutionContext: "system", LibraryRun: lr}, http.StatusBadRequest, "INVALID_EXECUTION_CONTEXT"},
		"an undeclared parameter": {OperatorPayloadSignBeginRequest{LibraryRun: &OperatorPayloadSignLibraryRun{ScriptID: rsigScriptID, Version: "1.0.0", Parameters: map[string]string{"other": "x"}}}, http.StatusBadRequest, "INVALID_LIBRARY_RUN"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newRunSigFixture(t)
			tc.req.Selector = f.selector
			rec := f.envelopeAs(t, f.signerPrincipal(), tc.req)
			require.Equal(t, tc.status, rec.Code, rec.Body.String())
			assert.Equal(t, tc.code, errCode(t, rec.Body.Bytes()))
		})
	}
	t.Run("a selector that matches nothing", func(t *testing.T) {
		f := newRunSigFixture(t)
		rec := f.envelopeAs(t, f.signerPrincipal(), OperatorPayloadSignBeginRequest{Selector: "id:no-such-device", LibraryRun: lr})
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		assert.Equal(t, "NO_TARGETS_MATCHED", errCode(t, rec.Body.Bytes()))
	})
	t.Run("a caller without workflow:execute", func(t *testing.T) {
		f := newRunSigFixture(t)
		p := f.signerPrincipal()
		p.Permissions = []string{OperatorPayloadSignGrant}
		rec := f.envelopeAs(t, p, OperatorPayloadSignBeginRequest{Selector: f.selector, LibraryRun: lr})
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "INSUFFICIENT_PERMISSIONS", errCode(t, rec.Body.Bytes()))
	})
	t.Run("a caller without operator-payload:sign", func(t *testing.T) {
		f := newRunSigFixture(t)
		rec := f.envelopeAs(t, f.tech, OperatorPayloadSignBeginRequest{Selector: f.selector, LibraryRun: lr})
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	})
}

// A parameter the controller fills at dispatch (an admin binding here; a dna_path
// is the same) is signed by name, not value: the envelope's content lists it and
// leaves its default out of the signed values, the run records the names with the
// signature, and the device's entry carries the value the controller resolved. A
// binding set after the person signed changes the run: the signature no longer
// verifies and nothing starts.
func TestRunSignature_ControllerFilledParametersAreSignedByName(t *testing.T) {
	t.Parallel()
	bind := func(t *testing.T, f *runSigFixture) {
		require.NoError(t, f.srv.storePrivilegeMetadata(context.Background(), publishTenant, rsigScriptID,
			&ScriptPrivilegeMetadata{ParamPlatformBindings: map[string]string{"level": "hardware.tier"}}))
	}
	controllerContent := func(t *testing.T, f *runSigFixture) []byte {
		vs, err := f.f.library.GetForTenant(publishTenant, rsigScriptID, "1.0.0")
		require.NoError(t, err)
		sum := sha256.Sum256([]byte(vs.Content))
		content, err := operatorpayload.LibraryRunContent(operatorpayload.LibraryRun{
			ScriptID: rsigScriptID, ScriptSHA256: hex.EncodeToString(sum[:]), Shell: "bash",
			Parameters: map[string]string{"zone": "eu"}, ControllerParameters: []string{"level"},
		})
		require.NoError(t, err)
		return content
	}
	t.Run("signed by name", func(t *testing.T) {
		f := newRunSigFixture(t)
		bind(t, f)
		env := envelopeOf(t, f.envelopeAs(t, f.signerPrincipal(), OperatorPayloadSignBeginRequest{Selector: f.selector,
			LibraryRun: &OperatorPayloadSignLibraryRun{ScriptID: rsigScriptID, Version: "1.0.0", Parameters: map[string]string{"zone": "eu"}}}))
		assert.Equal(t, controllerContent(t, f), env.Content)

		exec := f.finished(t, f.runNow(t, f.tech, "1.0.0", "eu", f.x509Request(t, env)))
		require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
		sig := f.queuedSignature(t)
		assert.Equal(t, map[string]string{"zone": "eu"}, sig.Parameters)
		assert.Equal(t, []string{"level"}, sig.ControllerParameters)
		assert.True(t, sig.DNABound)
		queued := f.queue.PeekForDevice(f.device)
		assert.Equal(t, map[string]string{"zone": "eu", "level": "low"}, queued[0].Parameters,
			"the device has no hardware.tier: the controller fills the default")
	})
	t.Run("a binding set after signing", func(t *testing.T) {
		f := newRunSigFixture(t)
		req := f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
		bind(t, f)
		rec := f.runNow(t, f.tech, "1.0.0", "eu", req)
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		assert.Equal(t, errCodeRunSignatureNotVerified, rwCode(t, rec))
		f.assertNothingStarted(t)
	})
}

// topLevelCode is the code field of a workflow handler answer ({"error", "code"}),
// "" when there is none.
func topLevelCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body map[string]interface{}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
	code, _ := body["code"].(string)
	return code
}

// Every principal on a person channel must sign its run now of a library script,
// whether or not it is bound to an account. One with no account (a cfg Bearer
// session's no-account fallback; an mTLS admin certificate bound to no account) has
// no credential to sign with, so its run now is always refused and nothing starts:
// without a signature 400 RUN_SIGNATURE_REQUIRED (a tap does not stand in for it),
// with one 403 RUN_SIGNATURE_NOT_ALLOWED. An unbound admin certificate is refused by
// the permission gate itself (it holds nothing).
func TestRunSignature_EveryPersonChannelMustSign(t *testing.T) {
	t.Parallel()
	bearerNoAccount := func(f *runSigFixture) *Principal {
		sess := &session.Session{PrincipalID: "cli-no-account", TenantID: publishTenant, Assurance: session.AssuranceStrong}
		p := bearerSessionPrincipal(sess, nil, f.srv.bearerSessionScope(context.Background(), sess, nil, testRootTenantID))
		require.False(t, p.AccountBound)
		require.True(t, f.srv.hasPermission(p, "workflow:execute"), "the no-account fallback is an implicit admin")
		return p
	}
	mtlsBound := func(f *runSigFixture) *Principal {
		p := *f.tech
		p.Channel = AuthChannelMTLS
		return &p
	}
	t.Run("a cfg Bearer session with no account, no signature, with a tap", func(t *testing.T) {
		f := newRunSigFixture(t)
		rec := f.executeWithTap(t, bearerNoAccount(f), f.name, f.runNowRequest(nil), true)
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		assert.Equal(t, errCodeRunSignatureRequired, rwCode(t, rec))
		f.assertNothingStarted(t)
	})
	t.Run("a cfg Bearer session with no account, no signature, no tap", func(t *testing.T) {
		f := newRunSigFixture(t)
		rec := f.executeWithTap(t, bearerNoAccount(f), f.name, f.runNowRequest(nil), false)
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		assert.Equal(t, errCodeRunSignatureRequired, rwCode(t, rec))
		f.assertNothingStarted(t)
	})
	t.Run("a cfg Bearer session with no account, with a signature", func(t *testing.T) {
		f := newRunSigFixture(t)
		req := f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
		rec := f.executeWithTap(t, bearerNoAccount(f), f.name, f.runNowRequest(req), false)
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, errCodeRunSignatureNotAllowed, rwCode(t, rec))
		f.assertNothingStarted(t)
	})
	t.Run("an mTLS admin certificate bound to no account", func(t *testing.T) {
		f := newRunSigFixture(t)
		unbound := &Principal{Channel: AuthChannelMTLS, ID: "unbound-admin", Name: "mtls-admin:unbound-admin",
			Assurance: session.AssuranceStrong, Permissions: []string{}}
		rec := f.executeWithTap(t, unbound, f.name, f.runNowRequest(nil), true)
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "ADMIN_CERT_UNBOUND", errCode(t, rec.Body.Bytes()))
		f.assertNothingStarted(t)
	})
	t.Run("an mTLS admin certificate bound to an account, no signature", func(t *testing.T) {
		f := newRunSigFixture(t)
		rec := f.executeWithTap(t, mtlsBound(f), f.name, f.runNowRequest(nil), true)
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		assert.Equal(t, errCodeRunSignatureRequired, rwCode(t, rec))
		f.assertNothingStarted(t)
	})
	t.Run("an mTLS admin certificate bound to an account, signed", func(t *testing.T) {
		f := newRunSigFixture(t)
		req := f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
		exec := f.finished(t, f.executeWithTap(t, mtlsBound(f), f.name, f.runNowRequest(req), false))
		require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	})
}

// A run signature whose signed targets name a device that is not a device of the run
// tenant (a device of another tenant, or one that does not exist) is refused at the
// execute with 400 INVALID_RUN_SIGNATURE, even though the proof verifies and every
// device the run targets is signed; nothing starts and the nonce is not claimed.
func TestRunSignature_SignedTargetsOutsideTheRunTenantAreRefused(t *testing.T) {
	t.Parallel()
	for name, extra := range map[string]string{"a device of another tenant": rwOtherDev, "an unknown device": "no-such-device"} {
		t.Run(name, func(t *testing.T) {
			f := newRunSigFixture(t)
			f.targets = []string{f.device, extra}
			req := f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
			rec := f.runNow(t, f.tech, "1.0.0", "eu", req)
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Equal(t, errCodeInvalidRunSignature, rwCode(t, rec))
			f.assertNothingStarted(t)
			_, err := f.cs.GetConfig(context.Background(), runSignatureNonceKey(req.Nonce))
			assert.ErrorIs(t, err, cfgconfig.ErrConfigNotFound, "the refused signature's nonce is not claimed")
		})
	}
}

// envelopeAsIn is envelopeAs with query ("?...") on the path.
func (f *runSigFixture) envelopeAsIn(t *testing.T, p *Principal, query string, body OperatorPayloadSignBeginRequest) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(body)
	require.NoError(t, err)
	return f.serve(t, p, http.MethodPost, rwEnvelopeRoute, rwEnvelopeRoute+query, string(b), "",
		f.srv.requirePermission("operator-payload", "sign"), f.srv.handleLibraryRunEnvelope)
}

// The envelope's targets are the run tenant's devices only, the devices the run's
// step selects: a person of the parent tenant who runs in a child tenant
// (?tenant=) with the selector all signs only the child's devices, on the envelope
// route and on sign begin.
func TestRunSignature_EnvelopeTargetsAreTheRunTenantsDevices(t *testing.T) {
	t.Parallel()
	lr := &OperatorPayloadSignLibraryRun{ScriptID: rsigScriptID, Version: "1.0.0", Parameters: map[string]string{"zone": "eu"}}
	t.Run("envelope route", func(t *testing.T) {
		f := newRunSigFixture(t)
		env := envelopeOf(t, f.envelopeAsIn(t, f.signerPrincipal(), "?tenant="+rwChildTenant,
			OperatorPayloadSignBeginRequest{Selector: "all", LibraryRun: lr}))
		assert.Equal(t, []string{rwChildDev}, env.Targets)
	})
	t.Run("sign begin", func(t *testing.T) {
		f := newRunSigFixture(t)
		b, err := json.Marshal(OperatorPayloadSignBeginRequest{Selector: "all", LibraryRun: lr})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/operator-payload/sign/begin?tenant="+rwChildTenant, bytes.NewReader(b))
		req = withPrincipal(req, f.tech)
		req = req.WithContext(context.WithValue(req.Context(), webSessionIDContextKey, "sess-run-sig-child"))
		rec := httptest.NewRecorder()
		f.srv.handleOperatorPayloadSignBegin(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp struct {
			Data OperatorPayloadSignBeginResponse `json:"data"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.Equal(t, []string{rwChildDev}, resp.Data.Envelope.Targets)
	})
}

// The library-run envelope route's remaining refusals: a body that is not JSON, a
// selector over the run tenant's bound, a selector naming a device of another
// tenant or naming another tenant, and admin DNA bindings that cannot be read (503
// BINDINGS_UNAVAILABLE).
func TestRunSignature_EnvelopeRefusalsMore(t *testing.T) {
	t.Parallel()
	lr := &OperatorPayloadSignLibraryRun{ScriptID: rsigScriptID, Version: "1.0.0", Parameters: map[string]string{"zone": "eu"}}
	t.Run("a body that is not JSON", func(t *testing.T) {
		f := newRunSigFixture(t)
		rec := f.serve(t, f.signerPrincipal(), http.MethodPost, rwEnvelopeRoute, rwEnvelopeRoute, "{not json", "",
			f.srv.requirePermission("operator-payload", "sign"), f.srv.handleLibraryRunEnvelope)
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		assert.Equal(t, "INVALID_JSON", errCode(t, rec.Body.Bytes()))
	})
	t.Run("more targets than the run tenant allows", func(t *testing.T) {
		f := newRunSigFixture(t)
		blast := newTestBlastRadiusPolicyStore()
		require.NoError(t, blast.SetPolicy(context.Background(), &business.BlastRadiusPolicy{TenantID: publishTenant, MaxTargets: ptrInt(1)}))
		f.srv.SetBlastRadiusPolicyStore(blast)
		rec := f.envelopeAs(t, f.signerPrincipal(), OperatorPayloadSignBeginRequest{Selector: "all", LibraryRun: lr})
		require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
		assert.Equal(t, "BLAST_RADIUS_EXCEEDED", errCode(t, rec.Body.Bytes()))
		entries := auditEntriesByAction(t, f.srv, "operator_payload.dispatch")
		require.Len(t, entries, 1)
		requireKeyedPayloadDigest(t, f.srv, entries[0], f.signedContent(t, "1.0.0", "eu"))
		assert.NotContains(t, entries[0].Details, "payload_bytes", "left out for a library run")
	})
	for name, tc := range map[string]struct{ selector, code string }{
		"a device of another tenant": {"id:" + rwOtherDev, "NO_TARGETS_MATCHED"},
		"another tenant":             {"tenant-b/all", "INVALID_SELECTOR"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRunSigFixture(t)
			rec := f.envelopeAs(t, f.signerPrincipal(), OperatorPayloadSignBeginRequest{Selector: tc.selector, LibraryRun: lr})
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Equal(t, tc.code, errCode(t, rec.Body.Bytes()))
		})
	}
	t.Run("bindings that cannot be read", func(t *testing.T) {
		f := newRunSigFixture(t)
		damageBindings(t, f)
		rec := f.envelopeAs(t, f.signerPrincipal(), OperatorPayloadSignBeginRequest{Selector: f.selector, LibraryRun: lr})
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Equal(t, errCodeBindingsUnavailable, errCode(t, rec.Body.Bytes()))
	})
}

// damageBindings stores, for the fixture's script in the run tenant, admin parameter
// bindings that cannot be decoded.
func damageBindings(t *testing.T, f *runSigFixture) {
	t.Helper()
	data := []byte("{not json")
	require.NoError(t, f.srv.privilegeStore.StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
		Key:  &cfgconfig.ConfigKey{TenantID: publishTenant, Namespace: privilegeNamespace, Name: rsigScriptID},
		Data: data, Format: cfgconfig.ConfigFormatJSON, Checksum: fmt.Sprintf("%x", sha256.Sum256(data)),
		UpdatedAt: time.Now().UTC(), UpdatedBy: "test", Source: "test",
	}))
	_, err := f.srv.ScriptParamBindings(context.Background(), publishTenant, rsigScriptID)
	require.Error(t, err, "the bindings cannot be read")
}

// Every 503 of the execute route's run signature admission carries a code: the
// bindings that cannot be read (BINDINGS_UNAVAILABLE), no verifier and a nonce claim
// that cannot be decided (SERVICE_UNAVAILABLE). Nothing starts.
func TestRunSignature_UnavailableAnswersCarryACode(t *testing.T) {
	t.Parallel()
	t.Run("bindings that cannot be read", func(t *testing.T) {
		f := newRunSigFixture(t)
		req := f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu")))
		damageBindings(t, f)
		rec := f.runNow(t, f.tech, "1.0.0", "eu", req)
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Equal(t, errCodeBindingsUnavailable, topLevelCode(t, rec))
		f.assertNothingStarted(t)
	})
	t.Run("no verifier", func(t *testing.T) {
		f := newRunSigFixture(t)
		f.srv.workflowHandler.runSignatures = nil
		rec := f.runNow(t, f.tech, "1.0.0", "eu", f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu"))))
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Equal(t, errCodeServiceUnavailable, topLevelCode(t, rec))
	})
	t.Run("a nonce claim that cannot be decided", func(t *testing.T) {
		f := newRunSigFixture(t)
		f.srv.workflowHandler.configStore = noAtomicConfigStore{f.cs}
		rec := f.runNow(t, f.tech, "1.0.0", "eu", f.x509Request(t, f.envelope(f.signedContent(t, "1.0.0", "eu"))))
		require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Equal(t, errCodeServiceUnavailable, topLevelCode(t, rec))
	})
}

// A library_run is held to the checks the execute route's gate applies for
// workflow:execute, not only to holding the permission: a caller below the
// permission's assurance floor is challenged to step up, as the execute would
// challenge it, and gets no envelope.
func TestRunSignature_LibraryRunNeedsTheExecuteAssurance(t *testing.T) {
	t.Parallel()
	f := newRunSigFixture(t)
	weak := *f.tech
	weak.Assurance = session.AssuranceBasic
	b, err := json.Marshal(OperatorPayloadSignBeginRequest{Selector: f.selector,
		LibraryRun: &OperatorPayloadSignLibraryRun{ScriptID: rsigScriptID, Version: "1.0.0", Parameters: map[string]string{"zone": "eu"}}})
	require.NoError(t, err)
	rec := doSignBegin(t, f.srv, &weak, "sess-run-sig-weak", bytes.NewReader(b))
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "step_up_required")
}

// A library-run envelope for a selector on DNA leaves out a steward whose stored DNA cannot
// be read, and the response reports it: the person signs for the named targets only.
func TestRunSignature_EnvelopeReportsStewardWithUnreadDNA(t *testing.T) {
	t.Parallel()
	const unread = "rw-dev-child-unread"
	f := newRunSigFixture(t)
	f.srv.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: []fleet.StewardData{
		{ID: rwChildDev, TenantID: rwChildTenant, Status: "online", LastHeartbeat: time.Now(),
			DNAAttributes: map[string]string{"os": "linux"}},
		{ID: unread, TenantID: rwChildTenant, Status: "online", LastHeartbeat: time.Now(), DNAUnread: true},
	}})
	rec := f.envelopeAsIn(t, f.signerPrincipal(), "?tenant="+rwChildTenant, OperatorPayloadSignBeginRequest{Selector: "os:linux",
		LibraryRun: &OperatorPayloadSignLibraryRun{ScriptID: rsigScriptID, Version: "1.0.0", Parameters: map[string]string{"zone": "eu"}}})
	assert.Equal(t, []string{rwChildDev}, envelopeOf(t, rec).Targets)
	assert.JSONEq(t, `{"count":1,"reason":"dna_unreadable","steward_ids":["`+unread+`"]}`,
		rec.Header().Get(stewardsUndecidedHeader))
}

// A library-run envelope never names a deregistered or revoked steward of the run
// tenant (fleet.OnlyReachable), as every other selector resolution for an action:
// the selector all leaves them out, and naming one with id: matches nothing.
func TestRunSignature_EnvelopeLeavesOutRetiredStewards(t *testing.T) {
	t.Parallel()
	lr := &OperatorPayloadSignLibraryRun{ScriptID: rsigScriptID, Version: "1.0.0", Parameters: map[string]string{"zone": "eu"}}
	const deregistered, revoked = "rw-dev-child-deregistered", "rw-dev-child-revoked"
	retiredFleet := func(t *testing.T) *runSigFixture {
		f := newRunSigFixture(t)
		f.srv.fleetQuery = fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: []fleet.StewardData{
			{ID: rwChildDev, TenantID: rwChildTenant, Status: "online", LastHeartbeat: time.Now()},
			{ID: deregistered, TenantID: rwChildTenant, Status: string(business.StewardStatusDeregistered), LastHeartbeat: time.Now()},
			{ID: revoked, TenantID: rwChildTenant, Status: string(business.StewardStatusRevoked), LastHeartbeat: time.Now()},
		}})
		return f
	}
	t.Run("all leaves them out", func(t *testing.T) {
		f := retiredFleet(t)
		env := envelopeOf(t, f.envelopeAsIn(t, f.signerPrincipal(), "?tenant="+rwChildTenant,
			OperatorPayloadSignBeginRequest{Selector: "all", LibraryRun: lr}))
		assert.Equal(t, []string{rwChildDev}, env.Targets)
	})
	for _, id := range []string{deregistered, revoked} {
		t.Run("naming "+id+" matches nothing", func(t *testing.T) {
			f := retiredFleet(t)
			rec := f.envelopeAsIn(t, f.signerPrincipal(), "?tenant="+rwChildTenant,
				OperatorPayloadSignBeginRequest{Selector: "id:" + id, LibraryRun: lr})
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Equal(t, "NO_TARGETS_MATCHED", errCode(t, rec.Body.Bytes()))
		})
	}
}
