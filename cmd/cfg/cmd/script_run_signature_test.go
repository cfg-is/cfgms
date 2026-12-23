// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

// assertX509RunSignature checks that the execute body carries, and removes from it, a
// run_signature whose X.509 signature verifies over the envelope the controller issued.
func assertX509RunSignature(t *testing.T, c *runWorkflowController, body map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body["run_signature"])
	require.NoError(t, err)
	delete(body, "run_signature")
	var sig runSignature
	require.NoError(t, json.Unmarshal(raw, &sig))
	require.NotNil(t, sig.X509, "the execute carries an X.509 run_signature")
	assert.Nil(t, sig.WebAuthn, "exactly one proof")
	assert.Equal(t, c.envelope.Targets, sig.Targets)
	assert.Equal(t, c.envelope.Nonce, sig.Nonce)
	assert.Equal(t, c.envelope.ExpiresAt.Format(time.RFC3339), sig.ExpiresAt)

	block, _ := pem.Decode([]byte(sig.X509.PublicKey))
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	canonical, err := operatorpayload.CanonicalBytes(c.envelope.envelope())
	require.NoError(t, err)
	digest := sha256.Sum256(canonical)
	value, err := base64.StdEncoding.DecodeString(sig.X509.Value)
	require.NoError(t, err)
	assert.Equal(t, "ecdsa-sha256", sig.X509.Algorithm)
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.True(t, ecdsa.VerifyASN1(pub, digest[:], value), "the signature covers the controller's envelope")
}

// mutatedContent replaces the signed content of env with the content of run.
func mutatedContent(t *testing.T, env *passkeySignedEnvelope, change func(*operatorpayload.LibraryRun)) {
	t.Helper()
	run, err := decodeLibraryRun(env.Content)
	require.NoError(t, err)
	change(&run)
	env.Content, err = operatorpayload.LibraryRunContent(run)
	require.NoError(t, err)
}

// envelopeMismatches are envelopes that are not the run asked for, and what cfg says of each.
func envelopeMismatches(t *testing.T) map[string]struct {
	mutate func(*passkeySignedEnvelope)
	want   string
} {
	return map[string]struct {
		mutate func(*passkeySignedEnvelope)
		want   string
	}{
		"extra target":      {func(e *passkeySignedEnvelope) { e.Targets = append(e.Targets, "intruder") }, "did not resolve"},
		"missing target":    {func(e *passkeySignedEnvelope) { e.Targets = e.Targets[:1] }, "leaves out"},
		"no targets":        {func(e *passkeySignedEnvelope) { e.Targets = nil }, "no targets"},
		"other shell":       {func(e *passkeySignedEnvelope) { e.Shell = "bash" }, "not a library script run"},
		"execution context": {func(e *passkeySignedEnvelope) { e.ExecutionContext = "logged_in_user" }, "execution context"},
		"other script": {func(e *passkeySignedEnvelope) {
			mutatedContent(t, e, func(r *operatorpayload.LibraryRun) { r.ScriptID = "other" })
		}, "names script"},
		"changed parameter value": {func(e *passkeySignedEnvelope) {
			mutatedContent(t, e, func(r *operatorpayload.LibraryRun) { r.Parameters["env"] = "dev" })
		}, `parameter "env"`},
		"parameter left to the controller": {func(e *passkeySignedEnvelope) {
			mutatedContent(t, e, func(r *operatorpayload.LibraryRun) {
				delete(r.Parameters, "env")
				r.ControllerParameters = []string{"env"}
			})
		}, `parameter "env"`},
		"unknown content field": {func(e *passkeySignedEnvelope) {
			e.Content = []byte(strings.Replace(string(e.Content), `{"v":1,`, `{"v":1,"extra":true,`, 1))
		}, "not a canonical library run"},
		"duplicated content field": {func(e *passkeySignedEnvelope) {
			e.Content = []byte(strings.Replace(string(e.Content), `"script_id":`, `"script_id":"other","script_id":`, 1))
		}, "not a canonical library run"},
		"trailing content": {func(e *passkeySignedEnvelope) { e.Content = append(e.Content, []byte("{}")...) }, "not a canonical library run"},
	}
}

var twoRunTargets = []map[string]any{{"id": "s1", "status": "online"}, {"id": "s2", "status": "online"}}

func TestStewardRunScript_EnvelopeThatIsNotTheRunAskedForIsNotSigned(t *testing.T) {
	for name, tc := range envelopeMismatches(t) {
		t.Run(name, func(t *testing.T) {
			ciReportOnFailure(t)
			c := newRunWorkflowController(t)
			c.matches = twoRunTargets
			c.envelopeMutate = tc.mutate
			useRunWorkflowController(t, c)
			stewardYes = true
			stewardRunParams = []string{"env=prod"}

			err := runRunScript(stewardRunScriptCmd, nil)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "refusing to sign")
			assert.Contains(t, err.Error(), tc.want)
			assert.False(t, c.executed(), "nothing is executed")
		})
	}
}

// Declared defaults the person did not give are signed with the run and printed.
func TestStewardRunScript_SignedDefaultsArePrinted(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.envelopeMutate = func(e *passkeySignedEnvelope) {
		mutatedContent(t, e, func(r *operatorpayload.LibraryRun) { r.Parameters["level"] = "low" })
		c.envelope = *e
	}
	useRunWorkflowController(t, c)
	stewardRunParams = []string{"env=prod"}

	stderr := captureStderr(t, func() {
		_ = captureStdout(t, func() { require.NoError(t, runRunScript(stewardRunScriptCmd, nil)) })
	})
	assert.Contains(t, stderr, "level=low")
	assert.NotContains(t, stderr, "env=prod")
	assert.True(t, c.executed())
}

func TestStewardRunScript_NoSigningCredentialNamesBothWays(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	useRunWorkflowController(t, c)
	signingCredentialSelector = "absent"

	err := runRunScript(stewardRunScriptCmd, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "operator signing credential")
	assert.Contains(t, err.Error(), "--passkey --authenticator")
	assert.Contains(t, err.Error(), "nothing was run")
	assert.False(t, c.executed())
	reqs, _, _ := c.snapshot()
	assert.NotContains(t, reqs, "POST "+libraryRunEnvelopePath)
}

func TestStewardRunScript_RunSignatureRefusalsAreExplained(t *testing.T) {
	for code, tc := range map[string]struct {
		status int
		want   string
	}{
		"RUN_SIGNATURE_REQUIRED":     {http.StatusBadRequest, "must be signed"},
		"RUN_SIGNATURE_NOT_ALLOWED":  {http.StatusForbidden, "only a person's own run now"},
		"INVALID_RUN_SIGNATURE":      {http.StatusBadRequest, "could not read the run signature"},
		"RUN_SIGNATURE_EXPIRED":      {http.StatusBadRequest, "clock"},
		"RUN_SIGNATURE_NOT_VERIFIED": {http.StatusBadRequest, "not yours over this run"},
		"RUN_SIGNATURE_NONCE_USED":   {http.StatusConflict, "already used"},
	} {
		t.Run(code, func(t *testing.T) {
			ciReportOnFailure(t)
			c := newRunWorkflowController(t)
			c.executeStatus, c.executeBody = tc.status, map[string]any{"error": "server text", "code": code}
			useRunWorkflowController(t, c)

			err := runRunScript(stewardRunScriptCmd, nil)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.Contains(t, err.Error(), "nothing started")
			assert.Contains(t, err.Error(), code)
		})
	}
}

// --passkey without --authenticator, or with --signing-credential, is refused before any request.
func TestStewardRunScript_PasskeyFlagsRefusedBeforeAnyRequest(t *testing.T) {
	for name, tc := range map[string]struct{ authenticator, credential, want string }{
		"no authenticator":        {"", "", "--authenticator"},
		"with signing credential": {"agent-1", "signing-key", "--signing-credential"},
	} {
		t.Run(name, func(t *testing.T) {
			ciReportOnFailure(t)
			c := newRunWorkflowController(t)
			useRunWorkflowController(t, c)
			origSelection, origPasskey := authenticatorSelection, stewardRunPasskey
			t.Cleanup(func() { authenticatorSelection, stewardRunPasskey = origSelection, origPasskey })
			t.Setenv(authenticatorEnvVar, "")
			authenticatorSelection, signingCredentialSelector, stewardRunPasskey = tc.authenticator, tc.credential, true

			err := runRunScript(stewardRunScriptCmd, nil)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			reqs, _, _ := c.snapshot()
			assert.Empty(t, reqs, "no request is made")
		})
	}
}

// A passkey signs only an envelope that is the run asked for, with the challenge of that
// envelope: on a mismatch no finish call is made.
func TestSignLibraryRun_PasskeyRefusesWhatIsNotTheRunAskedFor(t *testing.T) {
	run := libraryRunName{ScriptID: rwScript, Version: rwVersion, Parameters: map[string]string{"env": "prod"}}
	cases := envelopeMismatches(t)
	cases["challenge of another envelope"] = struct {
		mutate func(*passkeySignedEnvelope)
		want   string
	}{nil, "challenge does not match"}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ctl := newPasskeyExecEnv(t, []StewardInfo{{ID: "s1"}, {ID: "s2"}})
			ctl.beginMutate = func(resp *passkeyBeginView) {
				if tc.mutate == nil {
					resp.Assertion.Response.Challenge = make([]byte, 32)
					return
				}
				tc.mutate(&resp.Envelope)
				if len(resp.Envelope.Targets) > 0 {
					rechallenge(t, resp)
				}
			}
			client, err := getStewardClient()
			require.NoError(t, err)

			_, err = signLibraryRun(context.Background(), client, librarySignRequest{Selector: "os:linux", LibraryRun: run},
				"", []string{"s1", "s2"}, true)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			_, finishes, _ := ctl.counts()
			assert.Zero(t, finishes, "nothing is signed")
		})
	}
}

// Sign begin takes the same ?tenant= and ?origin= as the execute.
func TestSignLibraryRun_PasskeyBeginCarriesTheExecuteQuery(t *testing.T) {
	ctl := newPasskeyExecEnv(t, []StewardInfo{{ID: "s1"}})
	client, err := getStewardClient()
	require.NoError(t, err)

	sig, err := signLibraryRun(context.Background(), client, librarySignRequest{Selector: "os:linux",
		LibraryRun: libraryRunName{ScriptID: rwScript, Version: rwVersion}}, runScriptQuery("acme-corp", "msp-a"), []string{"s1"}, true)
	require.NoError(t, err)
	require.NotNil(t, sig.WebAuthn)
	assert.Nil(t, sig.X509)
	assert.Equal(t, []string{"origin=msp-a&tenant=acme-corp"}, ctl.beginQueries)
}

// Without steward:list, --yes signs for the devices the controller's envelope names and says
// how many.
func TestStewardRunScript_YesWithoutStewardListSignsTheResolvedDevices(t *testing.T) {
	ciReportOnFailure(t)
	c := newRunWorkflowController(t)
	c.matches = twoRunTargets
	c.executeOnly = true
	useRunWorkflowController(t, c)
	stewardYes = true

	stderr := captureStderr(t, func() {
		_ = captureStdout(t, func() { require.NoError(t, runRunScript(stewardRunScriptCmd, nil)) })
	})

	assert.Contains(t, stderr, "signing the run for 2 device(s)")
	_, _, body := c.snapshot()
	assertX509RunSignature(t, c, body) // its targets are the envelope's
}

// Without steward:list every check but the target comparison still refuses.
func TestStewardRunScript_YesWithoutStewardListStillChecksTheEnvelope(t *testing.T) {
	cases := envelopeMismatches(t)
	delete(cases, "extra target")
	delete(cases, "missing target")
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			ciReportOnFailure(t)
			c := newRunWorkflowController(t)
			c.matches = twoRunTargets
			c.executeOnly = true
			c.envelopeMutate = tc.mutate
			useRunWorkflowController(t, c)
			stewardYes = true
			stewardRunParams = []string{"env=prod"}

			var err error
			_ = captureStderr(t, func() { err = runRunScript(stewardRunScriptCmd, nil) })
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.False(t, c.executed(), "nothing is executed")
		})
	}
}
