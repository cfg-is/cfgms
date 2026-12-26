// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package commands

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/controller/dispatcher"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/steward/operatorroster"
	"github.com/cfgis/cfgms/pkg/cert"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

// Epic #6900: an unlocked steward verifies a person's signature over a library
// run when the command carries one, in addition to the publisher signature.

// unlockedRunFx is an unlocked steward handler trusting one publisher key, with
// controller CA roots and a verified roster authorizing one operator certificate.
type unlockedRunFx struct {
	ca     *cert.CA
	caPool *x509.CertPool
	op     *cert.Certificate
	pub    *rsa.PrivateKey
	h      *Handler
	events func() []*cpTypes.Event
}

func newUnlockedRunFx(t *testing.T, revokeOperator bool) *unlockedRunFx {
	t.Helper()
	ca, caPool := sigTestCA(t)
	op := sigTestOperatorCert(t, ca, boundPayloadSigning)
	var revoked []string
	if revokeOperator {
		revoked = []string{op.SerialNumber}
	}
	rev := operatorroster.NewRevocationVerifier(caPool)
	require.NoError(t, rev.VerifyManifest(
		signRosterManifest(t, ca, 1, time.Now(), revoked, rootScopeSignerEntry(op)), stewardtypes.ModuleTrustModeStrict))
	pub := sigTestRSAKey(t)
	h, events := newRevocationGateHandler(t, caPool, rev,
		script.TrustedKeyEntry{Name: "publisher", Thumbprint: computeThumbprintFromPEM(sigTestPubKeyPEM(pub))})
	return &unlockedRunFx{ca: ca, caPool: caPool, op: op, pub: pub, h: h, events: events}
}

// newUnlockedRun is a library run as a person signs it for the unlocked steward.
func newUnlockedRun(t *testing.T) libRun {
	r := newLibRun(t)
	r.params = map[string]string{"greeting": "hello-unlocked"}
	return r
}

// withPublisher adds the publisher's signature over body to p.
func (f *unlockedRunFx) withPublisher(t *testing.T, p map[string]interface{}, body string) map[string]interface{} {
	t.Helper()
	p["signature_algorithm"] = "rsa-sha256"
	p["signature_value"] = sigTestSignRSASHA256(t, f.pub, []byte(body))
	p["signature_public_key"] = sigTestPubKeyPEM(f.pub)
	return p
}

// x509Params are r's delivery params with the publisher signature and the
// person's X.509 run proof by signer.
func (f *unlockedRunFx) x509Params(t *testing.T, id string, r libRun, signer *cert.Certificate) map[string]interface{} {
	t.Helper()
	canonical, err := operatorpayload.CanonicalBytes(r.envelope(t))
	require.NoError(t, err)
	p := f.withPublisher(t, r.deliveryParams(id), r.body)
	p["run_signature_algorithm"] = "rsa-sha256"
	p["run_signature_value"] = sigTestSignWithCert(t, signer.PrivateKeyPEM, canonical)
	p["run_signature_public_key"] = string(signer.CertificatePEM)
	return p
}

// webAuthnParams are r's delivery params with the publisher signature and a
// WebAuthn run proof by a credential listed in a manifest signed under the CA.
func (f *unlockedRunFx) webAuthnParams(t *testing.T, id string, r libRun) map[string]interface{} {
	t.Helper()
	priv, pubKey := webauthntest.NewKey(t)
	credID := []byte("cred-" + id)
	manifest := sigTestSignManifest(t, sigTestSigningCert(t, f.ca), []authorizedWebAuthnCredential{sigTestAuthorizedEntry(credID, pubKey)})
	p := sigTestWebAuthnAssertionParams(t, priv, credID, manifest, r.content(t), operatorpayload.LibraryRunShell, r.targets, r.nonce, r.expires)
	for k, v := range r.deliveryParams(id) {
		p[k] = v
	}
	return f.withPublisher(t, p, r.body)
}

func (f *unlockedRunFx) handle(t *testing.T, id string, p map[string]interface{}) error {
	t.Helper()
	err := f.h.HandleCommand(context.Background(), testSignedCommandWithParams(id, cpTypes.CommandExecuteScript, p))
	f.h.Wait()
	return err
}

// requireRanWith asserts a run completed and printed want, and returns its output.
func (f *unlockedRunFx) requireRanWith(t *testing.T, want string) string {
	t.Helper()
	evt := firstEventOfType(f.events(), cpTypes.EventScriptCompleted)
	require.NotNil(t, evt, "the library run must execute")
	stdout, _ := evt.Details["stdout"].(string)
	assert.Contains(t, stdout, want)
	return stdout
}

// requireRefused asserts p is refused as unauthenticated and nothing runs.
func (f *unlockedRunFx) requireRefused(t *testing.T, id string, p map[string]interface{}) {
	t.Helper()
	_ = f.refusal(t, id, p)
}

// refusal makes the assertions of requireRefused and returns the refusal, for a
// test that also checks what it says.
func (f *unlockedRunFx) refusal(t *testing.T, id string, p map[string]interface{}) error {
	t.Helper()
	err := f.handle(t, id, p)
	require.ErrorIs(t, err, ErrUnauthenticatedCommand)
	assert.Nil(t, firstEventOfType(f.events(), cpTypes.EventScriptCompleted), "a refused run must not execute")
	return err
}

func TestUnlockedPersonRun_X509Accepted(t *testing.T) {
	f := newUnlockedRunFx(t, false)
	require.NoError(t, f.handle(t, "ul-x509", f.x509Params(t, "ul-x509", newUnlockedRun(t), f.op)))
	f.requireRanWith(t, "greeting=hello-unlocked")
}

func TestUnlockedPersonRun_WebAuthnAccepted(t *testing.T) {
	f := newUnlockedRunFx(t, false)
	require.NoError(t, f.handle(t, "ul-wa", f.webAuthnParams(t, "ul-wa", newUnlockedRun(t))))
	f.requireRanWith(t, "greeting=hello-unlocked")
}

// The delivered run must be the signed run. Each mutation keeps a valid publisher
// signature over the delivered bytes, so only the person's proof refuses it.
func TestUnlockedPersonRun_DeliveredRunMustMatchSignedRun(t *testing.T) {
	cases := map[string]func(t *testing.T, f *unlockedRunFx, p map[string]interface{}){
		"changed script bytes": func(t *testing.T, f *unlockedRunFx, p map[string]interface{}) {
			other := echoScriptBody("other")
			p["script_content"] = base64.StdEncoding.EncodeToString([]byte(other))
			f.withPublisher(t, p, other)
		},
		"changed person parameter": func(_ *testing.T, _ *unlockedRunFx, p map[string]interface{}) {
			p["parameters"] = map[string]interface{}{"greeting": "changed"}
		},
		"extra parameter": func(_ *testing.T, _ *unlockedRunFx, p map[string]interface{}) {
			p["parameters"] = map[string]interface{}{"greeting": "hello-unlocked", "extra": "x"}
		},
		"missing parameter": func(_ *testing.T, _ *unlockedRunFx, p map[string]interface{}) {
			p["parameters"] = map[string]interface{}{}
		},
		"changed script id": func(_ *testing.T, _ *unlockedRunFx, p map[string]interface{}) { p["script_id"] = "other-script" },
		"changed execution context": func(_ *testing.T, _ *unlockedRunFx, p map[string]interface{}) {
			p["execution_context"] = string(script.ExecutionContextLoggedInUser)
		},
		"re-addressed targets": func(_ *testing.T, _ *unlockedRunFx, p map[string]interface{}) {
			p["targets"] = []string{"steward-test", "another"}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newUnlockedRunFx(t, false)
			p := f.x509Params(t, "ul-mut", newUnlockedRun(t), f.op)
			mutate(t, f, p)
			f.requireRefused(t, "ul-mut", p)
		})
	}
}

func TestUnlockedPersonRun_EnvelopeBindingRules(t *testing.T) {
	t.Run("other steward", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		r := newUnlockedRun(t)
		r.targets = []string{"other-steward"}
		err := f.refusal(t, "ul-tgt", f.x509Params(t, "ul-tgt", r, f.op))
		assert.Contains(t, err.Error(), "not in the signed target list")
	})
	t.Run("replayed nonce", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		p := f.x509Params(t, "ul-rp-1", newUnlockedRun(t), f.op)
		require.NoError(t, f.handle(t, "ul-rp-1", p))
		f.requireRanWith(t, "greeting=hello-unlocked")

		// The same person-signed run under a new command ID.
		err := f.handle(t, "ul-rp-2", p)
		require.ErrorIs(t, err, ErrUnauthenticatedCommand)
		assert.Contains(t, err.Error(), "nonce already used")
		completed := 0
		for _, e := range f.events() {
			if e.Type == cpTypes.EventScriptCompleted {
				completed++
			}
		}
		assert.Equal(t, 1, completed, "a replayed run must not run twice")
	})
	t.Run("expired", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		r := newUnlockedRun(t)
		r.expires = time.Now().Add(-time.Minute)
		err := f.refusal(t, "ul-exp", f.x509Params(t, "ul-exp", r, f.op))
		assert.Contains(t, err.Error(), "expired")
	})
	t.Run("expiry too far ahead", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		r := newUnlockedRun(t)
		r.expires = time.Now().Add(operatorpayload.ActionEnvelopeMaxTTL + time.Hour)
		err := f.refusal(t, "ul-long", f.x509Params(t, "ul-long", r, f.op))
		assert.Contains(t, err.Error(), "exceeds the maximum")
	})
	t.Run("operator certificate from another root", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		foreignCA, _ := sigTestCA(t)
		foreign := sigTestOperatorCert(t, foreignCA, boundPayloadSigning)
		err := f.refusal(t, "ul-foreign", f.x509Params(t, "ul-foreign", newUnlockedRun(t), foreign))
		assert.Contains(t, err.Error(), "certificate chain verification")
	})
	t.Run("revoked operator certificate", func(t *testing.T) {
		f := newUnlockedRunFx(t, true)
		err := f.refusal(t, "ul-rev", f.x509Params(t, "ul-rev", newUnlockedRun(t), f.op))
		assert.ErrorIs(t, err, operatorroster.ErrCertificateRevoked)
	})
}

// A proof that is present but incomplete or malformed refuses the command; it is
// never treated as absent.
func TestUnlockedPersonRun_PresentButInvalidProofRefused(t *testing.T) {
	cases := map[string]func(p map[string]interface{}){
		"partial x509 proof": func(p map[string]interface{}) {
			delete(p, "run_signature_algorithm")
			delete(p, "run_signature_public_key")
		},
		"garbage x509 proof": func(p map[string]interface{}) {
			p["run_signature_value"] = "bm90LWEtc2lnbmF0dXJl"
			p["run_signature_public_key"] = "not a certificate"
		},
		"lone webauthn manifest": func(p map[string]interface{}) {
			for _, k := range []string{"run_signature_algorithm", "run_signature_value", "run_signature_public_key"} {
				delete(p, k)
			}
			p["webauthn_manifest"] = "{}"
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newUnlockedRunFx(t, false)
			p := f.x509Params(t, "ul-bad", newUnlockedRun(t), f.op)
			mutate(p)
			f.requireRefused(t, "ul-bad", p)
		})
	}
}

// Each proof key on its own marks the command as carrying a person's proof: a
// library command with a valid publisher signature and only that one key is
// refused as a partial proof, never run on the publisher signature alone.
// The keys are listed here rather than read from personRunProofKeys, so a key
// dropped from that list fails its subtest instead of vanishing from it.
func TestUnlockedPersonRun_EachProofKeyAloneRefused(t *testing.T) {
	keys := []string{
		"run_signature_algorithm", "run_signature_value", "run_signature_public_key",
		"webauthn_authenticator_data", "webauthn_client_data_json", "webauthn_signature",
		"webauthn_credential_id", "webauthn_manifest",
	}
	for _, key := range personRunProofKeys {
		require.Contains(t, keys, key, "a new proof key needs a subtest here")
	}
	for _, key := range keys {
		t.Run(key, func(t *testing.T) {
			f := newUnlockedRunFx(t, false)
			r := newUnlockedRun(t)
			p := f.withPublisher(t, r.deliveryParams("ul-lone"), r.body)
			p[key] = "partial-proof"
			f.requireRefused(t, "ul-lone", p)
		})
	}
}

// A valid person's run does not stand in for the publisher signature.
func TestUnlockedPersonRun_PublisherSignatureStillRequired(t *testing.T) {
	t.Run("invalid publisher signature", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		r := newUnlockedRun(t)
		p := f.x509Params(t, "ul-pubbad", r, f.op)
		p["signature_value"] = sigTestSignRSASHA256(t, sigTestRSAKey(t), []byte(r.body))
		err := f.refusal(t, "ul-pubbad", p)
		assert.Contains(t, err.Error(), "library script verification failed")
	})
	t.Run("no publisher signature", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		p := f.x509Params(t, "ul-pubnone", newUnlockedRun(t), f.op)
		for _, k := range []string{"signature_algorithm", "signature_value", "signature_public_key"} {
			delete(p, k)
		}
		err := f.refusal(t, "ul-pubnone", p)
		assert.Contains(t, err.Error(), "requires a script signature")
	})
}

// Without a person's proof an unlocked steward checks the publisher signature
// only, as before: a schedule, event or grant run as the dispatcher builds it runs.
func TestUnlockedPersonRun_NoProofPublisherSignatureDecides(t *testing.T) {
	build := func(t *testing.T, f *unlockedRunFx, execID string, signer *rsa.PrivateKey) map[string]interface{} {
		body := paramEchoBody()
		exec := &script.QueuedExecution{
			ExecutionID: execID, ScriptRef: "disk-report", Shell: script.ShellType(platformShell()),
			Parameters: map[string]string{"greeting": "scheduled"}, Timeout: time.Minute,
		}
		prepared := &script.PreparedExecution{
			ExecutionID: execID, ScriptID: "disk-report", ScriptContent: body, Shell: script.ShellType(platformShell()),
			ScriptRef: "disk-report", SignatureAlgorithm: "rsa-sha256",
			SignatureValue: sigTestSignRSASHA256(t, signer, []byte(body)), SignaturePublicKey: sigTestPubKeyPEM(signer),
		}
		p := dispatcher.BuildScriptCommandParams(exec, prepared)
		require.False(t, hasPersonRunProof(&cpTypes.Command{Params: p}), "a dispatcher-built run carries no person's proof")
		return p
	}
	t.Run("valid publisher signature runs", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		require.NoError(t, f.handle(t, "ul-sched", build(t, f, "ul-sched", f.pub)))
		f.requireRanWith(t, "greeting=scheduled")
	})
	t.Run("untrusted publisher key refused", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		f.requireRefused(t, "ul-sched-bad", build(t, f, "ul-sched-bad", sigTestRSAKey(t)))
	})
}

// controllerParamEchoBody prints the person's greeting and the controller-filled
// site_code parameter.
func controllerParamEchoBody() string {
	if runtime.GOOS == "windows" {
		return `Write-Output "greeting=$env:CFGMS_PARAM_GREETING site=$env:CFGMS_PARAM_SITE_CODE"`
	}
	return `echo "greeting=$CFGMS_PARAM_GREETING site=$CFGMS_PARAM_SITE_CODE"`
}

// newControllerFilledRun is a run whose person signed greeting and left
// site_code to the controller.
func newControllerFilledRun(t *testing.T) libRun {
	r := newUnlockedRun(t)
	r.body = controllerParamEchoBody()
	r.controller = map[string]string{"site_code": "dna-site-42"}
	return r
}

func TestUnlockedPersonRun_ControllerParameters(t *testing.T) {
	t.Run("signed names with delivered values run with all values", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		require.NoError(t, f.handle(t, "ul-ctl", f.x509Params(t, "ul-ctl", newControllerFilledRun(t), f.op)))
		f.requireRanWith(t, "greeting=hello-unlocked site=dna-site-42")
	})
	t.Run("webauthn", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		require.NoError(t, f.handle(t, "ul-ctl-wa", f.webAuthnParams(t, "ul-ctl-wa", newControllerFilledRun(t))))
		f.requireRanWith(t, "greeting=hello-unlocked site=dna-site-42")
	})
	t.Run("a controller value for a name not signed, listed", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		p := f.x509Params(t, "ul-ctl-unsigned", newControllerFilledRun(t), f.op)
		p["parameters"] = map[string]interface{}{"greeting": "hello-unlocked", "site_code": "dna-site-42", "extra": "x"}
		p[controllerParametersParam] = []string{"extra", "site_code"}
		f.requireRefused(t, "ul-ctl-unsigned", p)
	})
	t.Run("a controller value for a name not signed, unlisted", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		p := f.x509Params(t, "ul-ctl-unlisted", newControllerFilledRun(t), f.op)
		p["parameters"] = map[string]interface{}{"greeting": "hello-unlocked", "site_code": "dna-site-42", "extra": "x"}
		f.requireRefused(t, "ul-ctl-unlisted", p)
	})
	t.Run("a person value relabelled as controller-filled", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		p := f.x509Params(t, "ul-ctl-relabel", newControllerFilledRun(t), f.op)
		p["parameters"] = map[string]interface{}{"greeting": "controller-chosen", "site_code": "dna-site-42"}
		p[controllerParametersParam] = []string{"greeting", "site_code"}
		f.requireRefused(t, "ul-ctl-relabel", p)
	})
	t.Run("the names list dropped", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		p := f.x509Params(t, "ul-ctl-dropped", newControllerFilledRun(t), f.op)
		delete(p, controllerParametersParam)
		f.requireRefused(t, "ul-ctl-dropped", p)
	})
	t.Run("a signed name with no delivered value runs without it", func(t *testing.T) {
		// An optional DNA-bound parameter the device has no value for: the person
		// signed that the controller fills the name; the controller had nothing to
		// fill, as a run no person signed would have nothing.
		f := newUnlockedRunFx(t, false)
		p := f.x509Params(t, "ul-ctl-missing", newControllerFilledRun(t), f.op)
		p["parameters"] = map[string]interface{}{"greeting": "hello-unlocked"}
		require.NoError(t, f.handle(t, "ul-ctl-missing", p))
		out := f.requireRanWith(t, "greeting=hello-unlocked")
		assert.NotContains(t, out, "dna-site-42")
	})
	t.Run("a signed name with no delivered value still refuses an unsigned value", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		p := f.x509Params(t, "ul-ctl-missing-extra", newControllerFilledRun(t), f.op)
		p["parameters"] = map[string]interface{}{"greeting": "hello-unlocked", "extra": "x"}
		f.requireRefused(t, "ul-ctl-missing-extra", p)
	})
	t.Run("more names than the cap", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		p := f.x509Params(t, "ul-ctl-many", newControllerFilledRun(t), f.op)
		// Repeats of the one signed name: the signed content de-duplicates them, so
		// only the cap on the list refuses this run.
		names := make([]string, maxScriptParameters+1)
		for i := range names {
			names[i] = "site_code"
		}
		p[controllerParametersParam] = names
		err := f.refusal(t, "ul-ctl-many", p)
		assert.ErrorIs(t, err, errControllerParameters)
	})
	t.Run("a malformed names list", func(t *testing.T) {
		f := newUnlockedRunFx(t, false)
		p := f.x509Params(t, "ul-ctl-malformed", newControllerFilledRun(t), f.op)
		p[controllerParametersParam] = []interface{}{"site_code", 7}
		err := f.refusal(t, "ul-ctl-malformed", p)
		assert.ErrorIs(t, err, errControllerParameters)
	})
}

// The run is carried through the real gRPC conversion with a verified outer
// signature: the parameters object and the names list arrive decoded and a
// digits-only script_id must still match the signature.
func TestUnlockedPersonRun_ProtoRoundTripAccepted(t *testing.T) {
	ca, caPool := sigTestCA(t)
	op := sigTestOperatorCert(t, ca, boundPayloadSigning)
	pub := sigTestRSAKey(t)
	signer, verifier := newTestSignerVerifier(t)
	cb, getEvents := collectEvents()
	h, err := New(&Config{
		StewardID: "steward-test", OnStatus: cb, Logger: newTestLogger(t), Verifier: verifier,
		SigningConfig: script.ModuleSigningConfig{
			TrustMode:   script.TrustModeTrustedKeys,
			TrustedKeys: []script.TrustedKeyEntry{{Name: "publisher", Thumbprint: computeThumbprintFromPEM(sigTestPubKeyPEM(pub))}},
		},
		RequireSignedAdhoc: true, ControllerCARoots: caPool,
		RevocationVerifier: newRosterVerifier(t, ca, caPool, rootScopeSignerEntry(op)),
	})
	require.NoError(t, err)
	h.RegisterExecuteScriptHandler()
	f := &unlockedRunFx{ca: ca, caPool: caPool, op: op, pub: pub, h: h, events: getEvents}

	r := newControllerFilledRun(t)
	r.scriptID = "4242"
	r.nonce = "1234567890"
	sc, err := cpTypes.SignCommand(wireCommand("ul-wire", cpTypes.CommandExecuteScript, f.x509Params(t, "ul-wire", r, op)), signer)
	require.NoError(t, err)
	got := wireRoundTrip(t, sc, nil)
	_, isString := got.Command.Params["parameters"].(string)
	require.False(t, isString, "the transport must have decoded the parameters object")
	_, isString = got.Command.Params["script_id"].(string)
	require.False(t, isString, "the transport must have decoded the digits-only script_id")

	require.NoError(t, h.HandleCommand(context.Background(), got))
	h.Wait()
	f.requireRanWith(t, "greeting=hello-unlocked site=dna-site-42")
}
