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
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	configsignature "github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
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

	operator, err := srv.certManager.GenerateClientCertificate(&cert.ClientCertConfig{
		CommonName: "run-sig-operator", ValidityDays: 1, KeySize: 2048, ClientID: "run-sig-operator",
		TemplateModifier: boundSigningMarker(f.tech.ID),
	})
	require.NoError(t, err)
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

// A run now without a run signature is unchanged: it starts and records none.
func TestRunSignature_RunNowWithoutOneIsUnchanged(t *testing.T) {
	f := newRunSigFixture(t)
	exec := f.finished(t, f.runNow(t, f.tech, "1.0.0", "eu", nil))
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	queued := f.queue.PeekForDevice(f.device)
	require.Len(t, queued, 1)
	_, ok := queued[0].PersonRunSignature()
	assert.False(t, ok)
	assert.NotContains(t, queued[0].Metadata, script.MetaPersonRunSignature)
}

// Every refusal is answered before anything starts.
func TestRunSignature_Refused(t *testing.T) {
	cases := map[string]struct {
		build  func(t *testing.T, f *runSigFixture) (*Principal, string, *RunSignatureRequest)
		status int
		code   string
	}{
		"another person's certificate": {func(t *testing.T, f *runSigFixture) (*Principal, string, *RunSignatureRequest) {
			other, err := f.srv.certManager.GenerateClientCertificate(&cert.ClientCertConfig{
				CommonName: "other", ValidityDays: 1, KeySize: 2048, ClientID: "other", TemplateModifier: boundSigningMarker("someone-else"),
			})
			require.NoError(t, err)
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
