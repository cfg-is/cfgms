// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package commands

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"maps"
	"runtime"
	"slices"
	"strconv"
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

// Epic #6900: a locked steward runs a library script only with a person's
// signature over that exact run (script id, script bytes, shell, parameters).

// paramEchoBody prints the greeting parameter and an environment variable the
// command's environment param names, so a test can see what the script was given.
func paramEchoBody() string {
	if runtime.GOOS == "windows" {
		return `Write-Output "greeting=$env:CFGMS_PARAM_GREETING probe=$env:LOCKED_ENV_PROBE"`
	}
	return `echo "greeting=$CFGMS_PARAM_GREETING probe=$LOCKED_ENV_PROBE"`
}

// libRun is one library run as a person signs it.
type libRun struct {
	scriptID string
	body     string
	shell    string
	params   map[string]string
	// controller holds the values the controller fills at dispatch, by name: the
	// person signs the names, the command delivers the values.
	controller map[string]string
	targets    []string
	nonce      string
	expires    time.Time
}

func newLibRun(t *testing.T) libRun {
	return libRun{
		scriptID: "disk-report",
		body:     paramEchoBody(),
		shell:    platformShell(),
		params:   map[string]string{"greeting": "hello-locked"},
		targets:  []string{lockedStewardID},
		nonce:    sigTestNonce(t),
		expires:  time.Now().Add(2 * time.Minute),
	}
}

// content is the LibraryRunContent the person signs for r.
func (r libRun) content(t *testing.T) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte(r.body))
	c, err := operatorpayload.LibraryRunContent(operatorpayload.LibraryRun{
		ScriptID: r.scriptID, ScriptSHA256: hex.EncodeToString(sum[:]), Shell: r.shell, Parameters: r.params,
		ControllerParameters: r.controllerNames(),
	})
	require.NoError(t, err)
	return c
}

func (r libRun) envelope(t *testing.T) operatorpayload.Envelope {
	return operatorpayload.Envelope{
		Content: r.content(t), Shell: operatorpayload.LibraryRunShell,
		Targets: r.targets, Nonce: r.nonce, ExpiresAt: r.expires,
	}
}

// controllerNames are the sorted names of r's controller-filled parameters.
func (r libRun) controllerNames() []string {
	if len(r.controller) == 0 {
		return nil
	}
	return slices.Sorted(maps.Keys(r.controller))
}

// deliveryParams are the params of a library command carrying r's script, shell,
// parameters (the signed values and the controller-filled ones) and envelope
// coordinates, without any proof.
func (r libRun) deliveryParams(id string) map[string]interface{} {
	p := map[string]interface{}{
		"execution_id":   "exec-" + id,
		"script_id":      r.scriptID,
		"script_content": base64.StdEncoding.EncodeToString([]byte(r.body)),
		"shell":          r.shell,
		"targets":        r.targets,
		"nonce":          r.nonce,
		"expires_at":     r.expires.UTC().Format(time.RFC3339),
	}
	if r.params != nil || r.controller != nil {
		params := make(map[string]interface{}, len(r.params)+len(r.controller))
		for k, v := range r.params {
			params[k] = v
		}
		for k, v := range r.controller {
			params[k] = v
		}
		p["parameters"] = params
	}
	if names := r.controllerNames(); names != nil {
		p[controllerParametersParam] = names
	}
	return p
}

// x509RunParams signs r with the fixture's operator certificate and returns the
// delivery params with the proof under run_signature_*.
func (lh *lockedHarness) x509RunParams(t *testing.T, id string, r libRun) map[string]interface{} {
	t.Helper()
	canonical, err := operatorpayload.CanonicalBytes(r.envelope(t))
	require.NoError(t, err)
	p := r.deliveryParams(id)
	p["run_signature_algorithm"] = "rsa-sha256"
	p["run_signature_value"] = sigTestSignWithCert(t, lh.fx.operator.PrivateKeyPEM, canonical)
	p["run_signature_public_key"] = string(lh.fx.operator.CertificatePEM)
	return p
}

// libraryRunCmd is a controller-signed library command carrying r signed by a person.
func (lh *lockedHarness) libraryRunCmd(t *testing.T, id string, r libRun) *cpTypes.SignedCommand {
	t.Helper()
	return lh.fx.sign(t, lockedCmd(id, cpTypes.CommandExecuteScript, lh.x509RunParams(t, id, r)))
}

// requireRanWith asserts the library run executed and printed want.
func (lh *lockedHarness) requireRanWith(t *testing.T, want string) string {
	t.Helper()
	evt := firstEventOfType(lh.events(), cpTypes.EventScriptCompleted)
	require.NotNil(t, evt, "the library run must execute")
	stdout, _ := evt.Details["stdout"].(string)
	assert.Contains(t, stdout, want)
	return stdout
}

func TestLockedLibraryRun_X509PersonRunAccepted(t *testing.T) {
	lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
	require.NoError(t, lh.handle(lh.libraryRunCmd(t, "lr-ok", newLibRun(t))))
	lh.h.Wait()
	lh.requireRanWith(t, "greeting=hello-locked")
	assert.Equal(t, "", lh.rs.last(), "an accepted run clears the reason")
	assert.Zero(t, lh.trust.RefusalCount("library_script"))
}

// webAuthnRunParams signs r with a WebAuthn credential listed in a manifest signed
// under the fixture's root and returns the delivery params with the assertion.
func (lh *lockedHarness) webAuthnRunParams(t *testing.T, id string, r libRun) map[string]interface{} {
	t.Helper()
	priv, pub := webauthntest.NewKey(t)
	credID := []byte("cred-" + id)
	manifest := sigTestSignManifest(t, lh.fx.signing, []authorizedWebAuthnCredential{{
		Kind: authorizedWebAuthnCredentialKind, CredentialID: credID, PublicKey: pub, RootScope: true, Grants: []string{operatorPayloadSignGrant},
	}})
	p := sigTestWebAuthnAssertionParams(t, priv, credID, manifest, r.content(t), operatorpayload.LibraryRunShell, r.targets, r.nonce, r.expires)
	for k, v := range r.deliveryParams(id) {
		p[k] = v
	}
	return p
}

func TestLockedLibraryRun_WebAuthnPersonRunAccepted(t *testing.T) {
	lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
	p := lh.webAuthnRunParams(t, "lr-wa", newLibRun(t))
	require.NoError(t, lh.handle(lh.fx.sign(t, lockedCmd("lr-wa", cpTypes.CommandExecuteScript, p))))
	lh.h.Wait()
	lh.requireRanWith(t, "greeting=hello-locked")
}

// A WebAuthn run proof binds the script bytes and parameter values the same way
// the X.509 proof does.
func TestLockedLibraryRun_WebAuthnDeliveredRunMustMatchSignedRun(t *testing.T) {
	cases := map[string]func(p map[string]interface{}){
		"changed script bytes": func(p map[string]interface{}) {
			p["script_content"] = base64.StdEncoding.EncodeToString([]byte(echoScriptBody("other")))
		},
		"changed parameter value": func(p map[string]interface{}) {
			p["parameters"] = map[string]interface{}{"greeting": "changed"}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
			p := lh.webAuthnRunParams(t, "lr-wa-mut", newLibRun(t))
			mutate(p)
			lh.requireLibraryRefused(t, lh.fx.sign(t, lockedCmd("lr-wa-mut", cpTypes.CommandExecuteScript, p)), "library_script")
		})
	}
}

// The publisher signature params a library command always carries are allowed
// and ignored: they neither authorize nor block a person's run.
func TestLockedLibraryRun_PublisherSignatureIgnored(t *testing.T) {
	lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
	r := newLibRun(t)
	p := lh.x509RunParams(t, "lr-pub", r)
	key := sigTestRSAKey(t)
	p["signature_algorithm"] = "rsa-sha256"
	p["signature_value"] = sigTestSignRSASHA256(t, key, []byte(r.body))
	p["signature_public_key"] = sigTestPubKeyPEM(key)
	require.NoError(t, lh.handle(lh.fx.sign(t, lockedCmd("lr-pub", cpTypes.CommandExecuteScript, p))))
	lh.h.Wait()
	lh.requireRanWith(t, "greeting=hello-locked")
}

// The steward never reads the environment param, so the script does not see it.
func TestLockedLibraryRun_EnvironmentParamNotSeenByScript(t *testing.T) {
	lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
	p := lh.x509RunParams(t, "lr-env", newLibRun(t))
	p["environment"] = map[string]interface{}{"LOCKED_ENV_PROBE": "leaked"}
	require.NoError(t, lh.handle(lh.fx.sign(t, lockedCmd("lr-env", cpTypes.CommandExecuteScript, p))))
	lh.h.Wait()
	stdout := lh.requireRanWith(t, "greeting=hello-locked")
	assert.NotContains(t, stdout, "leaked")
}

// The run is carried through the real gRPC conversion: the parameters object and
// a digits-only script_id arrive decoded and must still match the signature.
func TestLockedLibraryRun_ProtoRoundTripAccepted(t *testing.T) {
	lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
	r := newLibRun(t)
	r.scriptID = "4242"
	r.nonce = "1234567890"
	got := wireRoundTrip(t, lh.libraryRunCmd(t, "lr-wire", r), nil)
	_, isString := got.Command.Params["parameters"].(string)
	require.False(t, isString, "the transport must have decoded the parameters object")
	require.NoError(t, lh.handle(got))
	lh.h.Wait()
	lh.requireRanWith(t, "greeting=hello-locked")
}

// requireLibraryRefused asserts sc is refused, nothing runs and the refusal is
// counted under key.
func (lh *lockedHarness) requireLibraryRefused(t *testing.T, sc *cpTypes.SignedCommand, key string) {
	t.Helper()
	_ = lh.libraryRefusal(t, sc, key)
}

// libraryRefusal makes the assertions of requireLibraryRefused and returns the
// refusal, for a test that also checks what it wraps.
func (lh *lockedHarness) libraryRefusal(t *testing.T, sc *cpTypes.SignedCommand, key string) error {
	t.Helper()
	before := lh.trust.RefusalCount(key)
	err := lh.refuseAndAssertInert(t, sc)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrUnauthenticatedCommand)
	assert.Equal(t, before+1, lh.trust.RefusalCount(key), "refusal counted under %q", key)
	return err
}

func TestLockedLibraryRun_DeliveredRunMustMatchSignedRun(t *testing.T) {
	cases := map[string]func(p map[string]interface{}){
		"changed script bytes": func(p map[string]interface{}) {
			p["script_content"] = base64.StdEncoding.EncodeToString([]byte(echoScriptBody("other")))
		},
		"changed parameter value": func(p map[string]interface{}) {
			p["parameters"] = map[string]interface{}{"greeting": "changed"}
		},
		"extra parameter": func(p map[string]interface{}) {
			p["parameters"] = map[string]interface{}{"greeting": "hello-locked", "extra": "x"}
		},
		"missing parameter":  func(p map[string]interface{}) { p["parameters"] = map[string]interface{}{} },
		"parameters dropped": func(p map[string]interface{}) { delete(p, "parameters") },
		"changed script id":  func(p map[string]interface{}) { p["script_id"] = "other-script" },
		"changed shell":      func(p map[string]interface{}) { p["shell"] = "zsh" },
		"changed execution context": func(p map[string]interface{}) {
			p["execution_context"] = string(script.ExecutionContextLoggedInUser)
		},
		"re-addressed targets": func(p map[string]interface{}) {
			p["targets"] = []string{lockedStewardID, "another"}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
			p := lh.x509RunParams(t, "lr-mut", newLibRun(t))
			mutate(p)
			lh.requireLibraryRefused(t, lh.fx.sign(t, lockedCmd("lr-mut", cpTypes.CommandExecuteScript, p)), "library_script")
		})
	}
}

func TestLockedLibraryRun_EnvelopeBindingRules(t *testing.T) {
	t.Run("other steward", func(t *testing.T) {
		lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
		r := newLibRun(t)
		r.targets = []string{"other-steward"}
		lh.requireLibraryRefused(t, lh.libraryRunCmd(t, "lr-tgt", r), "library_script")
	})
	t.Run("replayed nonce", func(t *testing.T) {
		lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
		r := newLibRun(t)
		first := lh.libraryRunCmd(t, "lr-rp-1", r)
		require.NoError(t, lh.handle(first))
		lh.h.Wait()
		lh.requireRanWith(t, "greeting=hello-locked")

		// The same person-signed run under a new outer command ID and signature.
		again := lh.fx.sign(t, lockedCmd("lr-rp-2", cpTypes.CommandExecuteScript, first.Command.Params))
		err := lh.handle(again)
		lh.h.Wait()
		require.ErrorIs(t, err, ErrUnauthenticatedCommand)
		assert.EqualValues(t, 1, lh.trust.RefusalCount("library_script"))
		completed := 0
		for _, e := range lh.events() {
			if e.Type == cpTypes.EventScriptCompleted {
				completed++
			}
		}
		assert.Equal(t, 1, completed, "a replayed run must not run twice")
	})
	t.Run("expired", func(t *testing.T) {
		lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
		r := newLibRun(t)
		r.expires = time.Now().Add(-time.Minute)
		lh.requireLibraryRefused(t, lh.libraryRunCmd(t, "lr-exp", r), "library_script")
	})
	t.Run("expiry too far ahead", func(t *testing.T) {
		lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
		r := newLibRun(t)
		r.expires = time.Now().Add(operatorpayload.ActionEnvelopeMaxTTL + time.Hour)
		lh.requireLibraryRefused(t, lh.libraryRunCmd(t, "lr-long", r), "envelope_ttl")
	})
	t.Run("operator certificate from another root", func(t *testing.T) {
		// The foreign operator certificate is otherwise acceptable: it carries the
		// payload-signing marker and the account binding, it is not revoked, and the
		// roster verified under the baked root authorizes its serial. Only its chain
		// to the baked root fails.
		fx := newLockedFx(t, false)
		other := newLockedFx(t, false)
		lh := newLockedHarness(t, fx, harnessOpts{skipManifest: true})
		roots, err := cert.CertPoolFromPEM(fx.rootPEM)
		require.NoError(t, err)
		lh.trust.Revocation().SetTrust(roots, nil)
		manifest := signManifestWith(t, fx.signing, time.Now().UTC().Truncate(time.Second), nil,
			rootScopeSignerEntry(fx.operator), rootScopeSignerEntry(other.operator))
		require.NoError(t, lh.trust.Revocation().VerifyManifest(manifest, stewardtypes.ModuleTrustModeStrict))

		foreign := &lockedHarness{fx: &lockedFx{operator: other.operator}}
		p := foreign.x509RunParams(t, "lr-foreign", newLibRun(t))
		err = lh.libraryRefusal(t, fx.sign(t, lockedCmd("lr-foreign", cpTypes.CommandExecuteScript, p)), "library_script")
		assert.Contains(t, err.Error(), "certificate chain verification")
	})
}

func TestLockedLibraryRun_NoPersonRunRefused(t *testing.T) {
	t.Run("no signature", func(t *testing.T) {
		lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
		p := newLibRun(t).deliveryParams("lr-nosig")
		lh.requireLibraryRefused(t, lh.fx.sign(t, lockedCmd("lr-nosig", cpTypes.CommandExecuteScript, p)), "library_script")
	})
	t.Run("only the publisher signature", func(t *testing.T) {
		lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
		r := newLibRun(t)
		p := r.deliveryParams("lr-pubonly")
		key := sigTestRSAKey(t)
		p["signature_algorithm"] = "rsa-sha256"
		p["signature_value"] = sigTestSignRSASHA256(t, key, []byte(r.body))
		p["signature_public_key"] = sigTestPubKeyPEM(key)
		lh.requireLibraryRefused(t, lh.fx.sign(t, lockedCmd("lr-pubonly", cpTypes.CommandExecuteScript, p)), "library_script")
	})
	t.Run("a valid person run under the publisher signature keys", func(t *testing.T) {
		lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
		p := lh.x509RunParams(t, "lr-swapkeys", newLibRun(t))
		for _, k := range []string{"algorithm", "value", "public_key"} {
			p["signature_"+k] = p["run_signature_"+k]
			delete(p, "run_signature_"+k)
		}
		lh.requireLibraryRefused(t, lh.fx.sign(t, lockedCmd("lr-swapkeys", cpTypes.CommandExecuteScript, p)), "library_script")
	})
	t.Run("schedule, event or grant run as the dispatcher builds it", func(t *testing.T) {
		lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
		key := sigTestRSAKey(t)
		body := paramEchoBody()
		exec := &script.QueuedExecution{
			ExecutionID: "exec-sched", ScriptRef: "disk-report", Shell: script.ShellType(platformShell()),
			Parameters: map[string]string{"greeting": "hello-locked"}, Timeout: time.Minute,
		}
		prepared := &script.PreparedExecution{
			ExecutionID: "exec-sched", ScriptID: "disk-report", ScriptContent: body, Shell: script.ShellType(platformShell()),
			ScriptRef: "disk-report", SignatureAlgorithm: "rsa-sha256",
			SignatureValue: sigTestSignRSASHA256(t, key, []byte(body)), SignaturePublicKey: sigTestPubKeyPEM(key),
		}
		p := dispatcher.BuildScriptCommandParams(exec, prepared)
		require.Equal(t, "disk-report", p["script_id"])
		lh.requireLibraryRefused(t, lh.fx.sign(t, lockedCmd("lr-sched", cpTypes.CommandExecuteScript, p)), "library_script")
	})
}

func TestLockedLibraryRun_APIScopeRefused(t *testing.T) {
	lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
	p := lh.x509RunParams(t, "lr-scope", newLibRun(t))
	p["required_api_scope"] = []string{"devices:read"}
	lh.requireLibraryRefused(t, lh.fx.sign(t, lockedCmd("lr-scope", cpTypes.CommandExecuteScript, p)), "library_run_api_scope")

	// An empty scope asks for nothing and is accepted.
	p = lh.x509RunParams(t, "lr-noscope", newLibRun(t))
	p["required_api_scope"] = []string{}
	require.NoError(t, lh.handle(lh.fx.sign(t, lockedCmd("lr-noscope", cpTypes.CommandExecuteScript, p))))
	lh.h.Wait()
	lh.requireRanWith(t, "greeting=hello-locked")
}

// A locked steward runs only values the person signed: a signed run naming
// parameters the controller fills is refused under its own key, before any
// verification, even though the signature over it is valid.
func TestLockedLibraryRun_ControllerParametersRefused(t *testing.T) {
	t.Run("signed names with delivered values", func(t *testing.T) {
		lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
		r := newLibRun(t)
		r.controller = map[string]string{"site_code": "dna-value"}
		err := lh.libraryRefusal(t, lh.libraryRunCmd(t, "lr-ctl", r), "library_run_controller_param")
		assert.ErrorIs(t, err, errLibraryRunControllerParam)
		assert.Zero(t, lh.trust.RefusalCount("library_script"))
	})
	t.Run("a malformed list", func(t *testing.T) {
		lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
		p := lh.x509RunParams(t, "lr-ctl-bad", newLibRun(t))
		p[controllerParametersParam] = "site_code"
		lh.requireLibraryRefused(t, lh.fx.sign(t, lockedCmd("lr-ctl-bad", cpTypes.CommandExecuteScript, p)), "library_run_controller_param")
	})
	t.Run("an empty list names none and runs", func(t *testing.T) {
		lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
		p := lh.x509RunParams(t, "lr-ctl-empty", newLibRun(t))
		p[controllerParametersParam] = []string{}
		require.NoError(t, lh.handle(lh.fx.sign(t, lockedCmd("lr-ctl-empty", cpTypes.CommandExecuteScript, p))))
		lh.h.Wait()
		lh.requireRanWith(t, "greeting=hello-locked")
	})
}

func TestLockedLibraryRun_UnknownParamRefused(t *testing.T) {
	lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
	p := lh.x509RunParams(t, "lr-unknown", newLibRun(t))
	p["verb"] = "service.start"
	lh.requireLibraryRefused(t, lh.fx.sign(t, lockedCmd("lr-unknown", cpTypes.CommandExecuteScript, p)), "library_run_param")
}

// A person's library-run signature can never authorize an inline script: the
// LibraryRunShell value is refused as a script shell.
func TestLockedLibraryRun_RunSignaturePresentedAsInlineScriptRefused(t *testing.T) {
	lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
	r := newLibRun(t)
	content := r.content(t)
	// The inline envelope's content is exactly the run content and its shell is
	// LibraryRunShell, so its signed bytes equal the run signature's.
	p := sigTestOperatorEnvelopeParamsFull(t, lh.fx.operator.PrivateKeyPEM, string(lh.fx.operator.CertificatePEM),
		content, operatorpayload.LibraryRunShell, r.targets, r.nonce, r.expires)
	lh.requireLibraryRefused(t, lh.fx.sign(t, lockedCmd("lr-asinline", cpTypes.CommandExecuteScript, p)), "library_run_shell")

	// The same on an unlocked steward: preflight refuses the shell.
	ca, caPool := sigTestCA(t)
	op := sigTestOperatorCert(t, ca, boundPayloadSigning)
	h := newHandlerWithSigning(t, nil, true, caPool)
	authorizeOperators(t, h, ca, caPool, op)
	up := sigTestOperatorEnvelopeParamsFull(t, op.PrivateKeyPEM, string(op.CertificatePEM),
		content, operatorpayload.LibraryRunShell, []string{"steward-test"}, sigTestNonce(t), time.Now().Add(time.Minute))
	err := h.preflightScriptSignature(&cpTypes.Command{ID: "u-1", StewardID: "steward-test", Params: up})
	require.ErrorIs(t, err, ErrUnauthenticatedCommand)
	assert.Contains(t, err.Error(), "reserved for library-script runs")
}

// An inline-script envelope (signed over script bytes under a script shell) can
// never authorize a library run.
func TestLockedLibraryRun_InlineEnvelopePresentedAsLibraryRunRefused(t *testing.T) {
	t.Run("x509 under the run keys", func(t *testing.T) {
		lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
		r := newLibRun(t)
		inline := sigTestOperatorEnvelopeParamsFull(t, lh.fx.operator.PrivateKeyPEM, string(lh.fx.operator.CertificatePEM),
			[]byte(r.body), r.shell, r.targets, r.nonce, r.expires)
		p := r.deliveryParams("lr-inl-x")
		p["run_signature_algorithm"] = inline["signature_algorithm"]
		p["run_signature_value"] = inline["signature_value"]
		p["run_signature_public_key"] = inline["signature_public_key"]
		lh.requireLibraryRefused(t, lh.fx.sign(t, lockedCmd("lr-inl-x", cpTypes.CommandExecuteScript, p)), "library_script")
	})
	t.Run("x509 under the inline keys", func(t *testing.T) {
		lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
		p := lh.scriptCmd(t, "lr-inl-k").Command.Params
		p["script_id"] = "disk-report"
		lh.requireLibraryRefused(t, lh.fx.sign(t, lockedCmd("lr-inl-k", cpTypes.CommandExecuteScript, p)), "library_script")
	})
	t.Run("webauthn", func(t *testing.T) {
		fx := newLockedFx(t, false)
		lh := newLockedHarness(t, fx, harnessOpts{})
		priv, pub := webauthntest.NewKey(t)
		credID := []byte("cred-inl")
		manifest := sigTestSignManifest(t, fx.signing, []authorizedWebAuthnCredential{{
			Kind: authorizedWebAuthnCredentialKind, CredentialID: credID, PublicKey: pub, RootScope: true, Grants: []string{operatorPayloadSignGrant},
		}})
		r := newLibRun(t)
		p := sigTestWebAuthnAssertionParams(t, priv, credID, manifest, []byte(r.body), r.shell, r.targets, r.nonce, r.expires)
		p["script_id"] = r.scriptID
		p["parameters"] = map[string]interface{}{"greeting": "hello-locked"}
		lh.requireLibraryRefused(t, fx.sign(t, lockedCmd("lr-inl-wa", cpTypes.CommandExecuteScript, p)), "library_script")
	})
}

// Every reserved envelope shell is refused as the interpreter of a library run, even
// when the person signed the run with it. The library-run shell itself is refused by
// the parameter guard; the other reserved shells by the run verification.
func TestLockedLibraryRun_ReservedShellRefused(t *testing.T) {
	cases := []struct {
		shell, key string
	}{
		{operatorpayload.LibraryRunShell, "library_run_shell"},
		{operatorpayload.ActionShell, "library_script"},
		{operatorpayload.TerminalShell, "library_script"},
		{operatorpayload.WorkflowShell, "library_script"},
	}
	for _, tc := range cases {
		t.Run(tc.shell, func(t *testing.T) {
			lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
			r := newLibRun(t)
			r.shell = tc.shell
			err := lh.libraryRefusal(t, lh.libraryRunCmd(t, "lr-shell", r), tc.key)
			assert.Contains(t, err.Error(), "not a script shell")
		})
	}
}

// More than maxScriptParameters parameters are refused even when the person signed
// them all.
func TestLockedLibraryRun_TooManyParametersRefused(t *testing.T) {
	lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
	r := newLibRun(t)
	r.params = make(map[string]string, maxScriptParameters+1)
	for i := 0; i <= maxScriptParameters; i++ {
		r.params["p"+strconv.Itoa(i)] = "v"
	}
	p := lh.x509RunParams(t, "lr-many", r)
	// Delivered as map[string]string, the form the run verification's own count
	// bound applies to.
	p["parameters"] = r.params
	err := lh.libraryRefusal(t, lh.fx.sign(t, lockedCmd("lr-many", cpTypes.CommandExecuteScript, p)), "library_script")
	assert.ErrorIs(t, err, errInvalidScriptParameters)
}

func TestLockedLibraryRun_NonStringScriptIDRefused(t *testing.T) {
	lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{})
	r := newLibRun(t)
	r.scriptID = "4242"
	p := lh.x509RunParams(t, "lr-numid", r)
	p["script_id"] = 4242
	err := lh.libraryRefusal(t, lh.fx.sign(t, lockedCmd("lr-numid", cpTypes.CommandExecuteScript, p)), "library_script")
	assert.Contains(t, err.Error(), "script_id must be a string")
}

func TestLockedLibraryRun_RevocationRules(t *testing.T) {
	t.Run("revoked operator certificate", func(t *testing.T) {
		fx := newLockedFx(t, false)
		opSerial := mustCert(t, fx.operator.CertificatePEM).SerialNumber.String()
		lh := newLockedHarness(t, fx, harnessOpts{revoked: []string{opSerial}})
		err := lh.libraryRefusal(t, lh.libraryRunCmd(t, "lr-rev", newLibRun(t)), "library_script")
		assert.ErrorIs(t, err, operatorroster.ErrCertificateRevoked)
	})
	t.Run("stale revocation state", func(t *testing.T) {
		lh := newLockedHarness(t, newLockedFx(t, false), harnessOpts{manifestIssued: time.Now().Add(-3 * time.Minute)})
		lh.requireLibraryRefused(t, lh.libraryRunCmd(t, "lr-stale", newLibRun(t)), cpTypes.ReasonCodeLockedRevocationStale)
		assert.Equal(t, cpTypes.ReasonCodeLockedRevocationStale, lh.rs.last())
	})
}
