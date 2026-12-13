// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package commands

import (
	"context"
	"crypto/ecdsa"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
	"github.com/cfgis/cfgms/pkg/testutil/webauthntest"
)

// The gRPC receive path decodes every JSON-parsable param (a manifest object, a
// digits-only nonce), so these tests carry operator proofs through the real wire
// conversion; in-process Command literals never exercise that decode.

type wireFx struct {
	signer   signature.Signer
	h        *Handler
	store    *memCommandStore
	priv     *ecdsa.PrivateKey
	credID   []byte
	manifest []byte
	operator *cert.Certificate

	n    atomic.Int32
	mu   sync.Mutex
	seen map[string]interface{}
	verr error
}

func newWireFx(t *testing.T) *wireFx {
	t.Helper()
	ca, caPool := sigTestCA(t)
	priv, pubKey := webauthntest.NewKey(t)
	credID := []byte("webauthn-cred-wire-001")
	operator := sigTestOperatorCert(t, ca, boundPayloadSigning)
	signer, verifier := newTestSignerVerifier(t)
	store := newMemCommandStore()

	h, err := New(&Config{
		StewardID:          "steward-test",
		OnStatus:           noopStatus,
		Logger:             newTestLogger(t),
		Store:              store,
		Verifier:           verifier,
		RequireSignedAdhoc: true,
		ControllerCARoots:  caPool,
		RevocationVerifier: newRosterVerifier(t, ca, caPool, rootScopeSignerEntry(operator)),
		ReplayWindow:       5 * time.Minute,
	})
	require.NoError(t, err)
	t.Cleanup(h.Wait)

	return &wireFx{
		signer: signer, h: h, store: store, priv: priv, credID: credID, operator: operator,
		manifest: sigTestSignManifest(t, sigTestSigningCert(t, ca), []authorizedWebAuthnCredential{sigTestAuthorizedEntry(credID, pubKey)}),
	}
}

// register installs a counting handler for typ that records the params it was
// dispatched with and, when verify is set, the error it returns for that command.
func (fx *wireFx) register(typ cpTypes.CommandType, verify func(*cpTypes.Command) error) {
	fx.h.RegisterHandler(typ, func(_ context.Context, cmd *cpTypes.Command) error {
		var err error
		if verify != nil {
			err = verify(cmd)
		}
		fx.mu.Lock()
		fx.seen, fx.verr = cmd.Params, err
		fx.mu.Unlock()
		fx.n.Add(1)
		return nil
	})
}

func (fx *wireFx) dispatched() (map[string]interface{}, error) {
	fx.mu.Lock()
	defer fx.mu.Unlock()
	return fx.seen, fx.verr
}

func (fx *wireFx) webauthnParams(t *testing.T, content []byte, shell string) map[string]interface{} {
	t.Helper()
	return sigTestWebAuthnAssertionParams(t, fx.priv, fx.credID, fx.manifest, content, shell,
		[]string{"steward-test"}, sigTestNonce(t), time.Now().Add(5*time.Minute))
}

func (fx *wireFx) scriptParams(t *testing.T, id string) map[string]interface{} {
	t.Helper()
	p := fx.webauthnParams(t, []byte(echoScriptBody("wire")), platformShell())
	p["execution_id"] = id
	return p
}

func (fx *wireFx) actionParams(t *testing.T, id string) (map[string]interface{}, []byte) {
	t.Helper()
	content := testActionContent(t, operatorpayload.Action{Verb: "service.start", TargetKind: "service", TargetName: "nginx"})
	params := fx.webauthnParams(t, content, operatorpayload.ActionShell)
	delete(params, "script_content")
	delete(params, "shell")
	params["execution_id"] = id
	params["verb"] = "service.start"
	params["target"] = map[string]interface{}{"kind": "service", "name": "nginx"}
	params["parameters"] = map[string]string{}
	return params, content
}

func (fx *wireFx) terminalParams(t *testing.T, sessionID string) (map[string]interface{}, []byte) {
	t.Helper()
	content, err := operatorpayload.TerminalContent("steward-test", allowedShell())
	require.NoError(t, err)
	params := fx.webauthnParams(t, content, operatorpayload.TerminalShell)
	delete(params, "script_content")
	params["shell"] = allowedShell()
	params["session_id"] = sessionID
	params["cols"] = float64(100)
	params["rows"] = float64(30)
	return params, content
}

func (fx *wireFx) x509ScriptParams(t *testing.T, id, nonce string) map[string]interface{} {
	t.Helper()
	p := sigTestOperatorEnvelopeParamsFull(t, fx.operator.PrivateKeyPEM, string(fx.operator.CertificatePEM),
		[]byte(echoScriptBody("wire")), platformShell(), []string{"steward-test"}, nonce, time.Now().Add(5*time.Minute))
	p["execution_id"] = id
	return p
}

func wireCommand(id string, typ cpTypes.CommandType, params map[string]interface{}) *cpTypes.Command {
	return &cpTypes.Command{ID: id, Type: typ, StewardID: "steward-test", Timestamp: time.Now(), Params: params}
}

func wireRoundTrip(t *testing.T, sc *cpTypes.SignedCommand, mutate func(pb *transportpb.Command)) *cpTypes.SignedCommand {
	t.Helper()
	pb := grpc.SignedCommandToProto(sc)
	require.NotNil(t, pb)
	if mutate != nil {
		mutate(pb)
	}
	got := grpc.SignedCommandFromProto(pb)
	require.NotNil(t, got)
	return got
}

func (fx *wireFx) wire(t *testing.T, cmd *cpTypes.Command, mutate func(pb *transportpb.Command)) *cpTypes.SignedCommand {
	t.Helper()
	sc, err := cpTypes.SignCommand(cmd, fx.signer)
	require.NoError(t, err)
	return wireRoundTrip(t, sc, mutate)
}

func (fx *wireFx) handle(t *testing.T, got *cpTypes.SignedCommand) error {
	t.Helper()
	err := fx.h.HandleCommand(context.Background(), got)
	fx.h.Wait()
	return err
}

// manifestSignatureRefusal is in the error only when the manifest reached its own
// signature check as a string; a manifest that arrived decoded fails earlier, on parse.
const manifestSignatureRefusal = "manifest signature verification failed"

func requireManifestDecoded(t *testing.T, got *cpTypes.SignedCommand, wantManifest string) {
	t.Helper()
	_, isString := got.Command.Params["webauthn_manifest"].(string)
	require.False(t, isString, "the transport must have decoded the manifest object")
	require.Equal(t, wantManifest, got.RawParams["webauthn_manifest"])
}

func manifestOf(t *testing.T, params map[string]interface{}) string {
	t.Helper()
	m, ok := params["webauthn_manifest"].(string)
	require.True(t, ok)
	return m
}

func TestWebAuthnInlineCommand_ProtoRoundTrip(t *testing.T) {
	fx := newWireFx(t)
	fx.register(cpTypes.CommandExecuteScript, nil)

	t.Run("webauthn dispatched with the original params", func(t *testing.T) {
		params := fx.scriptParams(t, "wire-wa-1")
		want := manifestOf(t, params)
		got := fx.wire(t, wireCommand("wire-wa-1", cpTypes.CommandExecuteScript, params), nil)
		requireManifestDecoded(t, got, want)

		require.NoError(t, fx.handle(t, got))
		require.EqualValues(t, 1, fx.n.Load())
		seen, _ := fx.dispatched()
		assert.Equal(t, want, seen["webauthn_manifest"])
		assert.Equal(t, []string{"steward-test"}, extractStringSlice(seen["targets"]))
	})

	t.Run("x509 dispatched", func(t *testing.T) {
		before := fx.n.Load()
		got := fx.wire(t, wireCommand("wire-x509-1", cpTypes.CommandExecuteScript, fx.x509ScriptParams(t, "wire-x509-1", sigTestNonce(t))), nil)
		require.NoError(t, fx.handle(t, got))
		assert.Equal(t, before+1, fx.n.Load())
	})

	t.Run("manifest changed after signing is refused and inert", func(t *testing.T) {
		before := fx.n.Load()
		got := fx.wire(t, wireCommand("wire-tamper-1", cpTypes.CommandExecuteScript, fx.scriptParams(t, "wire-tamper-1")),
			func(pb *transportpb.Command) {
				orig := pb.Params["webauthn_manifest"]
				pb.Params["webauthn_manifest"] = strings.Replace(orig, "\"version\":1", "\"version\":2", 1)
				require.NotEqual(t, orig, pb.Params["webauthn_manifest"])
			})
		err := fx.handle(t, got)
		require.ErrorIs(t, err, ErrUnauthenticatedCommand)
		assert.Equal(t, before, fx.n.Load())
		_, recErr := fx.store.GetCommandRecord(context.Background(), "wire-tamper-1")
		assert.Error(t, recErr, "a refused command must leave no command record")
	})

	t.Run("manifest altered before the controller signed is refused by the manifest check", func(t *testing.T) {
		before := fx.n.Load()
		params := fx.scriptParams(t, "wire-tamper-2")
		orig := manifestOf(t, params)
		params["webauthn_manifest"] = strings.Replace(orig, "\"version\":1", "\"version\":2", 1)
		require.NotEqual(t, orig, params["webauthn_manifest"])

		err := fx.handle(t, fx.wire(t, wireCommand("wire-tamper-2", cpTypes.CommandExecuteScript, params), nil))
		require.ErrorIs(t, err, ErrUnauthenticatedCommand)
		assert.NotErrorIs(t, err, signature.ErrSignatureMismatch)
		assert.Contains(t, err.Error(), manifestSignatureRefusal)
		assert.Equal(t, before, fx.n.Load())
	})
}

// A command one controller node forwards to a peer is decoded there and encoded
// again for the steward: a second wire hop. The steward must accept it as it
// accepts the same command delivered directly.
func TestWebAuthnInlineCommand_PeerForwarded_ProtoRoundTrip(t *testing.T) {
	fx := newWireFx(t)
	fx.register(cpTypes.CommandExecuteScript, nil)

	params := fx.scriptParams(t, "wire-peer-1")
	want := manifestOf(t, params)
	sc, err := cpTypes.SignCommand(wireCommand("wire-peer-1", cpTypes.CommandExecuteScript, params), fx.signer)
	require.NoError(t, err)

	peer := wireRoundTrip(t, sc, nil)
	requireManifestDecoded(t, peer, want)
	require.NotEqual(t, want, cpTypes.InterfaceParamsToStringMap(peer.Command.Params)["webauthn_manifest"],
		"re-encoding the decoded manifest must change it, or this test proves nothing")

	got := wireRoundTrip(t, peer, nil)
	requireManifestDecoded(t, got, want)

	require.NoError(t, fx.handle(t, got))
	require.EqualValues(t, 1, fx.n.Load())
	seen, _ := fx.dispatched()
	assert.Equal(t, want, seen["webauthn_manifest"])
}

func TestWebAuthnActionAndTerminal_ProtoRoundTrip(t *testing.T) {
	t.Run("steward action", func(t *testing.T) {
		fx := newWireFx(t)
		params, content := fx.actionParams(t, "wire-act-1")
		for key := range params {
			require.True(t, stewardActionParamKeys[key], "param %q is not a steward_action key", key)
		}
		fx.requireEnvelopeVerified(t, "wire-act-1", cpTypes.CommandStewardAction, params, content, operatorpayload.ActionShell)
	})

	t.Run("open terminal", func(t *testing.T) {
		fx := newWireFx(t)
		params, content := fx.terminalParams(t, "sess-wire")
		fx.requireEnvelopeVerified(t, "wire-term-1", cpTypes.CommandOpenTerminal, params, content, operatorpayload.TerminalShell)
	})
}

func TestWebAuthnActionAndTerminal_RealHandlers_ProtoRoundTrip(t *testing.T) {
	t.Run("steward action", func(t *testing.T) {
		fx := newWireFx(t)
		ctrl := &recordingServiceController{self: map[string]bool{}}
		fx.h.registerStewardAction(ctrl, newPlatformProcessController())
		params, _ := fx.actionParams(t, "wire-real-act-1")

		got := fx.wire(t, wireCommand("wire-real-act-1", cpTypes.CommandStewardAction, params), nil)
		require.NoError(t, fx.handle(t, got))
		assert.Equal(t, []string{"start:nginx"}, ctrl.callList())
	})

	t.Run("open terminal", func(t *testing.T) {
		fx := newWireFx(t)
		dialer := newBlockingDialer()
		fx.h.RegisterOpenTerminalHandler(dialer)
		params, _ := fx.terminalParams(t, "sess-real")

		got := fx.wire(t, wireCommand("wire-real-term-1", cpTypes.CommandOpenTerminal, params), nil)
		require.NoError(t, fx.handle(t, got))
		select {
		case call := <-dialer.callCh:
			assert.Equal(t, dialCall{SessionID: "sess-real", Shell: allowedShell(), Cols: 100, Rows: 30}, call)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for TerminalDialer.Dial")
		}
		dialer.allowReturn(nil)
	})
}

// requireEnvelopeVerified round-trips the command and asserts the handler for its
// type ran and verified the operator envelope over the content the real handler uses.
func (fx *wireFx) requireEnvelopeVerified(t *testing.T, id string, typ cpTypes.CommandType, params map[string]interface{}, content []byte, shell string) {
	t.Helper()
	fx.register(typ, func(cmd *cpTypes.Command) error { return fx.h.verifyOperatorEnvelope(cmd, content, shell) })
	want := manifestOf(t, params)
	got := fx.wire(t, wireCommand(id, typ, params), nil)
	requireManifestDecoded(t, got, want)

	require.NoError(t, fx.handle(t, got))
	require.EqualValues(t, 1, fx.n.Load(), "the command must have been dispatched")
	_, verr := fx.dispatched()
	require.NoError(t, verr)
}

// lockedWebAuthnScript returns the round-tripped, controller-signed WebAuthn script
// command; alter rewrites the manifest string before the controller signs.
func lockedWebAuthnScript(t *testing.T, fx *lockedFx, id string, alter func(string) string) *cpTypes.SignedCommand {
	t.Helper()
	priv, pub := webauthntest.NewKey(t)
	credID := []byte("cred-1")
	manifest := sigTestSignManifest(t, fx.signing, []authorizedWebAuthnCredential{{
		Kind: authorizedWebAuthnCredentialKind, CredentialID: credID, PublicKey: pub, RootScope: true, Grants: []string{operatorPayloadSignGrant},
	}})
	params := sigTestWebAuthnAssertionParams(t, priv, credID, manifest, []byte(echoScriptBody("wa")), platformShell(),
		[]string{lockedStewardID}, sigTestNonce(t), time.Now().Add(time.Minute))
	want := manifestOf(t, params)
	if alter != nil {
		params["webauthn_manifest"] = alter(want)
		require.NotEqual(t, want, params["webauthn_manifest"])
		want = manifestOf(t, params)
	}

	signed := fx.sign(t, lockedCmd(id, cpTypes.CommandExecuteScript, params))
	got := wireRoundTrip(t, signed, nil)
	requireManifestDecoded(t, got, want)
	require.Equal(t, signed.SignerChainPEM, got.SignerChainPEM)
	require.Equal(t, cpTypes.SigningPayloadV2, cpTypes.CommandPayloadVersion(&got.Command))
	return got
}

func TestLockedWebAuthnInlineCommand_ProtoRoundTrip(t *testing.T) {
	fx := newLockedFx(t, false)
	lh := newLockedHarness(t, fx, harnessOpts{})
	got := lockedWebAuthnScript(t, fx, "wire-locked-1", nil)

	require.NoError(t, lh.h.HandleLockedCommand(context.Background(), got, fx.link()))
	lh.h.Wait()
	require.NotNil(t, firstEventOfType(lh.events(), cpTypes.EventScriptCompleted))
}

func TestLockedWebAuthnInlineCommand_AlteredManifest_ProtoRoundTrip(t *testing.T) {
	fx := newLockedFx(t, false)
	lh := newLockedHarness(t, fx, harnessOpts{})
	got := lockedWebAuthnScript(t, fx, "wire-locked-2", func(m string) string {
		return strings.Replace(m, "\"version\":1", "\"version\":2", 1)
	})

	err := lh.h.HandleLockedCommand(context.Background(), got, fx.link())
	lh.h.Wait()
	require.ErrorIs(t, err, ErrUnauthenticatedCommand)
	assert.Contains(t, err.Error(), manifestSignatureRefusal)
	require.Nil(t, firstEventOfType(lh.events(), cpTypes.EventScriptCompleted))
}

func TestX509InlineCommand_DigitsOnlyNonce_ProtoRoundTrip(t *testing.T) {
	fx := newWireFx(t)
	fx.register(cpTypes.CommandExecuteScript, nil)

	got := fx.wire(t, wireCommand("wire-nonce-1", cpTypes.CommandExecuteScript, fx.x509ScriptParams(t, "wire-nonce-1", "1234567890123456")), nil)
	_, isString := got.Command.Params["nonce"].(string)
	require.False(t, isString, "a digits-only nonce must have been decoded to a number")

	require.NoError(t, fx.handle(t, got))
	assert.EqualValues(t, 1, fx.n.Load())
}

func restoreRoundTrip(t *testing.T, params map[string]interface{}) *cpTypes.SignedCommand {
	t.Helper()
	cmd := wireCommand("restore-1", cpTypes.CommandExecuteScript, params)
	return wireRoundTrip(t, &cpTypes.SignedCommand{Command: *cmd}, nil)
}

func TestRestoreOperatorProofParams(t *testing.T) {
	const manifest = `{"manifest":{"version":1},"signature":"x"}`

	t.Run("nil RawParams leaves Params untouched", func(t *testing.T) {
		held := map[string]interface{}{"webauthn_manifest": map[string]interface{}{"a": "b"}, "nonce": float64(1)}
		sc := &cpTypes.SignedCommand{Command: cpTypes.Command{Params: map[string]interface{}{
			"webauthn_manifest": map[string]interface{}{"a": "b"}, "nonce": float64(1),
		}}}
		restoreOperatorProofParams(sc)
		assert.Equal(t, held, sc.Command.Params)
	})

	t.Run("wire strings restored, other params stay decoded", func(t *testing.T) {
		got := restoreRoundTrip(t, map[string]interface{}{
			"webauthn_manifest": manifest, "nonce": "1234567890", "expires_at": "2026-01-02T03:04:05Z",
			"targets": []string{"steward-test"}, "cols": float64(100),
		})
		_, isString := got.Command.Params["nonce"].(string)
		require.False(t, isString)

		restoreOperatorProofParams(got)
		assert.Equal(t, manifest, got.Command.Params["webauthn_manifest"])
		assert.Equal(t, got.RawParams["webauthn_manifest"], got.Command.Params["webauthn_manifest"])
		assert.Equal(t, "1234567890", got.Command.Params["nonce"])
		assert.Equal(t, "2026-01-02T03:04:05Z", got.Command.Params["expires_at"])
		assert.Equal(t, []string{"steward-test"}, extractStringSlice(got.Command.Params["targets"]))
		_, targetsString := got.Command.Params["targets"].(string)
		assert.False(t, targetsString)
		assert.Equal(t, float64(100), got.Command.Params["cols"])
	})

	t.Run("listed key absent from RawParams is not added", func(t *testing.T) {
		got := restoreRoundTrip(t, map[string]interface{}{"nonce": "1234567890"})
		restoreOperatorProofParams(got)
		assert.NotContains(t, got.Command.Params, "signature_value")
		assert.NotContains(t, got.Command.Params, "webauthn_manifest")
	})

	t.Run("nil Params is filled from RawParams", func(t *testing.T) {
		sc := &cpTypes.SignedCommand{RawParams: map[string]string{"webauthn_manifest": manifest}}
		restoreOperatorProofParams(sc)
		assert.Equal(t, manifest, sc.Command.Params["webauthn_manifest"])
	})

	t.Run("empty raw value stays an empty string", func(t *testing.T) {
		sc := &cpTypes.SignedCommand{
			Command:   cpTypes.Command{Params: map[string]interface{}{"nonce": float64(1)}},
			RawParams: map[string]string{"nonce": ""},
		}
		restoreOperatorProofParams(sc)
		assert.Contains(t, sc.Command.Params, "nonce")
		assert.Equal(t, "", sc.Command.Params["nonce"])
	})
}
