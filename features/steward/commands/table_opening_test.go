// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package commands

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/steward/operatorroster"
	"github.com/cfgis/cfgms/pkg/cert"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

// openingFx is an unlocked steward in sigTestStewardTenant, its controller's signing
// certificate and the passkey of a person.
type openingFx struct {
	h       *Handler
	events  func() []*cpTypes.Event
	signing *cert.Certificate
	key     *ecdsa.PrivateKey
	pub     []byte
	credID  []byte
}

func newOpeningFx(t *testing.T) *openingFx {
	t.Helper()
	ca, caPool := sigTestCA(t)
	cb, events := collectEvents()
	h, err := New(&Config{
		StewardID:          "steward-test",
		TenantID:           sigTestStewardTenant,
		OnStatus:           cb,
		Logger:             newTestLogger(t),
		RequireSignedAdhoc: true,
		ControllerCARoots:  caPool,
		RevocationVerifier: operatorroster.NewRevocationVerifier(caPool),
	})
	require.NoError(t, err)
	h.RegisterExecuteScriptHandler()
	key, pub := webauthntest.NewKey(t)
	return &openingFx{h: h, events: events, signing: sigTestSigningCert(t, ca), key: key, pub: pub, credID: []byte("opening-cred")}
}

// entry is the roster entry of the person: an account in the steward's tenant.
func (f *openingFx) entry(grants ...string) authorizedWebAuthnCredential {
	return authorizedWebAuthnCredential{
		Kind: authorizedWebAuthnCredentialKind, CredentialID: f.credID, PublicKey: f.pub,
		TenantID: sigTestStewardTenant, Grants: grants,
	}
}

func (f *openingFx) manifest(t *testing.T, entries ...authorizedWebAuthnCredential) string {
	t.Helper()
	return string(sigTestSignManifest(t, f.signing, entries))
}

func (f *openingFx) manifestAt(t *testing.T, issued time.Time, entries ...authorizedWebAuthnCredential) string {
	t.Helper()
	return string(sigTestSignManifestAt(t, f.signing, entries, issued.UTC().Truncate(time.Second),
		&webauthnRelyingParty{ID: sigTestRPID, Origins: []string{sigTestAssertionOrigin}}))
}

// opening returns the opening of table that the person signed, with a ceremony that ends
// at expires.
func (f *openingFx) opening(t *testing.T, table string, expires time.Time) *transportpb.OsqueryTableOpening {
	t.Helper()
	o := &transportpb.OsqueryTableOpening{
		Table: table, QuerySetId: "set-1", TenantId: sigTestStewardTenant,
		Nonce: "opening-nonce", ExpiresAt: expires.UTC().Format(time.RFC3339),
	}
	env, err := operatorpayload.TableOpeningEnvelope(operatorpayload.TableOpening{
		TenantID: o.TenantId, QuerySetID: o.QuerySetId, Table: o.Table,
	}, o.Nonce, expires)
	require.NoError(t, err)
	f.sign(t, o, env)
	return o
}

// sign puts the person's assertion over env into o.
func (f *openingFx) sign(t *testing.T, o *transportpb.OsqueryTableOpening, env operatorpayload.Envelope) {
	t.Helper()
	_, proof := sigTestWebAuthnProof(t, f.key, f.credID, nil, env.Content, env.Shell, env.Targets, env.Nonce, env.ExpiresAt)
	var p webauthnAssertionProof
	require.NoError(t, json.Unmarshal(proof, &p))
	o.CredentialId, o.AuthenticatorData, o.ClientDataJson, o.Signature = p.CredentialID, p.AuthenticatorData, p.ClientDataJSON, p.Signature
}

func (f *openingFx) script(t *testing.T, id, manifest string) error {
	t.Helper()
	params := sigTestWebAuthnAssertionParams(t, f.key, f.credID, []byte(manifest), []byte(echoScriptBody("ran")), platformShell(),
		[]string{"steward-test"}, sigTestNonce(t), time.Now().Add(time.Minute))
	params["execution_id"] = id
	err := f.h.HandleCommand(context.Background(), testSignedCommandWithParams(id, cpTypes.CommandExecuteScript, params))
	f.h.Wait()
	return err
}

func (f *openingFx) refuses(t *testing.T, o *transportpb.OsqueryTableOpening, manifest, why string) {
	t.Helper()
	err := f.h.VerifyTableOpening(o, manifest)
	require.ErrorIs(t, err, ErrUnauthenticatedCommand)
	assert.Contains(t, err.Error(), why)
}

func TestVerifyTableOpening_Accepted(t *testing.T) {
	f := newOpeningFx(t)
	manifest := f.manifest(t, f.entry(openRiskyTableGrant))
	o := f.opening(t, "file", time.Now().Add(time.Minute))
	for range 3 {
		require.NoError(t, f.h.VerifyTableOpening(o, manifest), "one opening serves many queries")
	}
	require.NoError(t, f.h.VerifyTableOpening(f.opening(t, "file", time.Now().AddDate(-1, 0, 0)), manifest),
		"the expiry ends the ceremony, not the opening")

	root := f.entry(operatorPayloadSignGrant, openRiskyTableGrant)
	root.TenantID, root.RootScope = "", true
	require.NoError(t, f.h.VerifyTableOpening(o, f.manifest(t, root)))

	above := f.entry(openRiskyTableGrant)
	above.TenantID, above.CoveredTenantIDs = "msp-a", []string{sigTestStewardTenant}
	require.NoError(t, f.h.VerifyTableOpening(o, f.manifest(t, above)))
}

func TestVerifyTableOpening_EachSignedFieldCounts(t *testing.T) {
	f := newOpeningFx(t)
	manifest := f.manifest(t, f.entry(openRiskyTableGrant))
	for name, change := range map[string]func(*transportpb.OsqueryTableOpening){
		"table":  func(o *transportpb.OsqueryTableOpening) { o.Table = "hash" },
		"set":    func(o *transportpb.OsqueryTableOpening) { o.QuerySetId = "set-2" },
		"tenant": func(o *transportpb.OsqueryTableOpening) { o.TenantId = "client-2" },
		"nonce":  func(o *transportpb.OsqueryTableOpening) { o.Nonce = "another" },
		"expiry": func(o *transportpb.OsqueryTableOpening) {
			o.ExpiresAt = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		},
	} {
		t.Run(name, func(t *testing.T) {
			o := f.opening(t, "file", time.Now().Add(time.Minute))
			require.NoError(t, f.h.VerifyTableOpening(o, manifest))
			change(o)
			f.refuses(t, o, manifest, "challenge does not match")
		})
	}
	t.Run("signature", func(t *testing.T) {
		o := f.opening(t, "file", time.Now().Add(time.Minute))
		o.Signature = f.opening(t, "hash", time.Now().Add(time.Minute)).Signature
		f.refuses(t, o, manifest, "signature")
	})
}

func TestVerifyTableOpening_SignerMustBeAllowed(t *testing.T) {
	f := newOpeningFx(t)
	o := f.opening(t, "file", time.Now().Add(time.Minute))

	other := f.entry(openRiskyTableGrant)
	other.CredentialID = []byte("another-cred")
	f.refuses(t, o, f.manifest(t, other), "not found")
	f.refuses(t, o, f.manifest(t), "not found")

	// The credential is listed, but with the key of somebody else.
	_, otherPub := webauthntest.NewKey(t)
	wrongKey := f.entry(openRiskyTableGrant)
	wrongKey.PublicKey = otherPub
	f.refuses(t, o, f.manifest(t, wrongKey), "signature")

	f.refuses(t, o, f.manifest(t, f.entry(operatorPayloadSignGrant)), openRiskyTableGrant)
	f.refuses(t, o, f.manifest(t, f.entry()), openRiskyTableGrant)
	f.refuses(t, o, f.manifest(t, f.entry("")), openRiskyTableGrant)

	foreign := f.entry(openRiskyTableGrant)
	foreign.TenantID, foreign.CoveredTenantIDs = "msp-b", []string{"client-2"}
	f.refuses(t, o, f.manifest(t, foreign), "does not cover this steward")
}

func TestVerifyTableOpening_ManifestMustBeTrusted(t *testing.T) {
	f := newOpeningFx(t)
	entry := f.entry(openRiskyTableGrant)
	o := f.opening(t, "file", time.Now().Add(time.Minute))
	good := f.manifest(t, entry)
	require.NoError(t, f.h.VerifyTableOpening(o, good))

	otherCA, _ := sigTestCA(t)
	f.refuses(t, o, string(sigTestSignManifest(t, sigTestSigningCert(t, otherCA), []authorizedWebAuthnCredential{entry})), "chain verification")
	f.refuses(t, o, f.manifestAt(t, time.Now().Add(-webauthnManifestMaxAge-time.Minute), entry), "freshness window")
	f.refuses(t, o, f.manifestAt(t, time.Now().Add(time.Hour), entry), "in the future")
	f.refuses(t, o, "", "roster is missing")
	f.refuses(t, o, "{}", "no signature")
	f.refuses(t, o, good+strings.Repeat(" ", maxOpeningManifestLen), "longer than")

	// The grant was added to the roster after the controller signed it.
	unsigned := f.manifest(t, f.entry(operatorPayloadSignGrant))
	forged := strings.Replace(unsigned, operatorPayloadSignGrant, openRiskyTableGrant, 1)
	require.NotEqual(t, unsigned, forged)
	f.refuses(t, o, forged, "manifest signature verification failed")
}

func TestVerifyTableOpening_BadInput(t *testing.T) {
	f := newOpeningFx(t)
	manifest := f.manifest(t, f.entry(openRiskyTableGrant))
	long := strings.Repeat("x", maxOpeningFieldLen+1)
	for name, tt := range map[string]struct {
		change func(*transportpb.OsqueryTableOpening)
		why    string
	}{
		"long table":        {func(o *transportpb.OsqueryTableOpening) { o.Table = long }, "table is longer"},
		"long set":          {func(o *transportpb.OsqueryTableOpening) { o.QuerySetId = long }, "query set ID is longer"},
		"long tenant":       {func(o *transportpb.OsqueryTableOpening) { o.TenantId = long }, "tenant ID is longer"},
		"long nonce":        {func(o *transportpb.OsqueryTableOpening) { o.Nonce = long }, "nonce is longer"},
		"long expiry":       {func(o *transportpb.OsqueryTableOpening) { o.ExpiresAt = long }, "expiry is longer"},
		"no expiry":         {func(o *transportpb.OsqueryTableOpening) { o.ExpiresAt = "" }, "invalid expiry"},
		"no table":          {func(o *transportpb.OsqueryTableOpening) { o.Table = "" }, "table is empty"},
		"upper case":        {func(o *transportpb.OsqueryTableOpening) { o.Table = "File" }, "lower case"},
		"no proof":          {func(o *transportpb.OsqueryTableOpening) { o.Signature = nil }, "incomplete"},
		"large proof field": {func(o *transportpb.OsqueryTableOpening) { o.Signature = make([]byte, maxWebAuthnAssertionFieldLen+1) }, "maximum allowed size"},
	} {
		t.Run(name, func(t *testing.T) {
			o := f.opening(t, "file", time.Now().Add(time.Minute))
			tt.change(o)
			f.refuses(t, o, manifest, tt.why)
		})
	}
	f.refuses(t, nil, manifest, "invalid expiry")
}

func TestVerifyTableOpening_NeedsControllerCA(t *testing.T) {
	f := newOpeningFx(t)
	h, err := New(&Config{StewardID: "steward-test", TenantID: sigTestStewardTenant, OnStatus: func(context.Context, *cpTypes.Event) {}, Logger: newTestLogger(t)})
	require.NoError(t, err)
	f.h = h
	f.refuses(t, f.opening(t, "file", time.Now().Add(time.Minute)), f.manifest(t, f.entry(openRiskyTableGrant)), "no controller CA")
}

// TestVerifyTableOpening_LockedStewardRefuses gives the locked handler the roots that would
// verify the opening, so that only the lock refuses it.
func TestVerifyTableOpening_LockedStewardRefuses(t *testing.T) {
	f := newOpeningFx(t)
	o, manifest := f.opening(t, "file", time.Now().Add(time.Minute)), f.manifest(t, f.entry(openRiskyTableGrant))
	require.NoError(t, f.h.VerifyTableOpening(o, manifest))
	locked := newLockedHarness(t, newLockedFx(t, false), harnessOpts{}).h
	locked.controllerCARoots, locked.tenantID = f.h.controllerCARoots, f.h.tenantID
	f.h = locked
	f.refuses(t, o, manifest, "locked steward")
}

// TestVerifyTableOpening_LeavesTheManifestFloor has a live query overtake a script that
// waits in the queue with an older manifest, and the reverse.
func TestVerifyTableOpening_LeavesTheManifestFloor(t *testing.T) {
	f := newOpeningFx(t)
	entry := f.entry(operatorPayloadSignGrant, openRiskyTableGrant)
	oldest := f.manifestAt(t, time.Now().Add(-10*time.Minute), entry)
	older := f.manifestAt(t, time.Now().Add(-5*time.Minute), entry)
	newest := f.manifestAt(t, time.Now(), entry)
	o := f.opening(t, "file", time.Now().Add(time.Minute))

	require.NoError(t, f.h.VerifyTableOpening(o, newest))
	require.NoError(t, f.script(t, "waited", older), "the opening must not move the floor past the waiting script")
	require.NoError(t, f.h.VerifyTableOpening(o, oldest), "the floor of the scripts does not bind an opening")

	// The floor itself still works.
	require.ErrorIs(t, f.script(t, "rolled-back", oldest), ErrUnauthenticatedCommand)
}

// TestTableOpening_ScriptAssertionIsNoOpening signs the content of an opening under other
// shells.
func TestTableOpening_ScriptAssertionIsNoOpening(t *testing.T) {
	f := newOpeningFx(t)
	manifest := f.manifest(t, f.entry(operatorPayloadSignGrant, openRiskyTableGrant))
	for _, shell := range []string{platformShell(), operatorpayload.ActionShell, operatorpayload.TerminalShell, operatorpayload.LibraryRunShell, operatorpayload.WorkflowShell} {
		expires := time.Now().Add(time.Minute)
		o := f.opening(t, "file", expires)
		env, err := operatorpayload.TableOpeningEnvelope(operatorpayload.TableOpening{
			TenantID: o.TenantId, QuerySetID: o.QuerySetId, Table: o.Table,
		}, o.Nonce, expires)
		require.NoError(t, err)
		env.Shell = shell
		f.sign(t, o, env)
		f.refuses(t, o, manifest, "challenge does not match")
	}
}

// TestTableOpening_IsNoCommand presents the assertion of an opening as each kind of
// command. The person holds both grants, so only the envelope refuses it.
func TestTableOpening_IsNoCommand(t *testing.T) {
	f := newOpeningFx(t)
	manifest := f.manifest(t, f.entry(operatorPayloadSignGrant, openRiskyTableGrant))
	expires := time.Now().Add(time.Minute)
	env, err := operatorpayload.TableOpeningEnvelope(operatorpayload.TableOpening{
		TenantID: "steward-test", QuerySetID: "set-1", Table: "file",
	}, sigTestNonce(t), expires)
	require.NoError(t, err)
	// The tenant has the ID of the steward, so the target would match too.
	params := func() map[string]interface{} {
		p := sigTestWebAuthnAssertionParams(t, f.key, f.credID, []byte(manifest), env.Content, env.Shell, env.Targets, env.Nonce, expires)
		p["execution_id"] = "opening-as-command"
		return p
	}
	for _, shell := range []string{operatorpayload.TableOpeningShell, platformShell()} {
		for _, scriptID := range []string{"", "library-script"} {
			p := params()
			p["shell"] = shell
			if scriptID != "" {
				p["script_id"] = scriptID
			}
			err := f.h.HandleCommand(context.Background(), testSignedCommandWithParams("opening-"+shell+scriptID, cpTypes.CommandExecuteScript, p))
			require.ErrorIs(t, err, ErrUnauthenticatedCommand, "shell %s, script %q", shell, scriptID)
			require.ErrorIs(t, f.h.verifyPersonRun(envelopeCmd(p)), ErrUnauthenticatedCommand)
		}
	}
	for _, shell := range []string{operatorpayload.ActionShell, operatorpayload.TerminalShell} {
		require.ErrorIs(t, f.h.verifyOperatorEnvelope(envelopeCmd(params()), env.Content, shell), ErrUnauthenticatedCommand)
	}
	f.h.Wait()
	assert.Nil(t, firstEventOfType(f.events(), cpTypes.EventScriptCompleted))
}

// TestOpenRiskyTableGrant_AuthorizesNoCommand: a person who may only open tables signs
// each kind of command correctly. The same command is accepted with the other grant.
func TestOpenRiskyTableGrant_AuthorizesNoCommand(t *testing.T) {
	f := newOpeningFx(t)
	verify := func(shell string, content []byte, grant string) error {
		p := sigTestWebAuthnAssertionParams(t, f.key, f.credID, []byte(f.manifest(t, f.entry(grant))), content, shell,
			[]string{"steward-test"}, sigTestNonce(t), time.Now().Add(time.Minute))
		return f.h.verifyOperatorEnvelope(envelopeCmd(p), content, shell)
	}
	terminal, err := operatorpayload.TerminalContent("steward-test", allowedShell())
	require.NoError(t, err)
	for shell, content := range map[string][]byte{
		platformShell():                 []byte(echoScriptBody("x")),
		operatorpayload.ActionShell:     testActionContent(t, testAction()),
		operatorpayload.TerminalShell:   terminal,
		operatorpayload.LibraryRunShell: newLibRun(t).content(t),
	} {
		require.NoError(t, verify(shell, content, operatorPayloadSignGrant), shell)
		err := verify(shell, content, openRiskyTableGrant)
		require.ErrorIs(t, err, ErrUnauthenticatedCommand, shell)
		assert.Contains(t, err.Error(), operatorPayloadSignGrant, shell)
	}

	require.ErrorIs(t, f.script(t, "open-only", f.manifest(t, f.entry(openRiskyTableGrant))), ErrUnauthenticatedCommand)
	assert.Nil(t, firstEventOfType(f.events(), cpTypes.EventScriptCompleted))
	require.NoError(t, f.script(t, "both", f.manifest(t, f.entry(openRiskyTableGrant, operatorPayloadSignGrant))))
	assert.NotNil(t, firstEventOfType(f.events(), cpTypes.EventScriptCompleted))
}

// TestOpenRiskyTableGrant_AuthorizesNoCertificateSigner: the X.509 roster entry of a
// command signer needs the signing grant as well.
func TestOpenRiskyTableGrant_AuthorizesNoCertificateSigner(t *testing.T) {
	ca, caPool := sigTestCA(t)
	signer := sigTestOperatorCert(t, ca, boundPayloadSigning)
	h := newHandlerWithSigning(t, nil, true, caPool)
	verify := func(grant string) error {
		entry := rootScopeSignerEntry(signer)
		entry.Grants = []string{grant}
		h.revocationVerifier = newRosterVerifier(t, ca, caPool, entry)
		content := testActionContent(t, testAction())
		p := signedActionParams(t, signer, content, []string{"steward-test"}, sigTestNonce(t), time.Now().Add(time.Minute))
		return h.verifyOperatorEnvelope(envelopeCmd(p), content, operatorpayload.ActionShell)
	}
	require.NoError(t, verify(operatorPayloadSignGrant))
	require.ErrorIs(t, verify(openRiskyTableGrant), ErrUnauthenticatedCommand)
}

func TestWebAuthnOperatorCredentialVerifier_EmptyGrantRefuses(t *testing.T) {
	f := newOpeningFx(t)
	env, proof := sigTestWebAuthnProof(t, f.key, f.credID, []byte(f.manifest(t, f.entry("", operatorPayloadSignGrant))),
		[]byte("echo hi"), "bash", []string{"steward-test"}, "nonce-1", time.Now().Add(time.Minute))
	v := newSigTestWebAuthnVerifier(f.h.controllerCARoots)
	require.NoError(t, v.Verify(env, proof))
	v.grant = ""
	require.ErrorContains(t, v.Verify(env, proof), "not granted")
}

func TestLibraryRunContent_RefusesTheOpeningShell(t *testing.T) {
	_, err := libraryRunContentOf(envelopeCmd(map[string]interface{}{
		"script_id": "s", "shell": operatorpayload.TableOpeningShell, "script_content": base64.StdEncoding.EncodeToString([]byte("x")),
	}))
	require.ErrorIs(t, err, ErrUnauthenticatedCommand)
}
