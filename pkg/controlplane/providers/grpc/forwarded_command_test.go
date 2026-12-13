// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package grpc

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
)

// Param strings a second encode from the decoded params would change: the
// decode turns the object into a map (keys come back sorted) and the number
// into a float64 (it comes back as 100000).
const (
	unsortedObjectParam = `{"b":1,"a":2}`
	nonCanonicalNumber  = "1e5"
)

// A command a peer node forwards is decoded by the internal delivery server
// and sent on with the local SendCommand. The steward must receive the strings
// the signing node put on the wire, with the signer chain per its lock state.
func TestSendCommand_PeerForwardedCommand_KeepsWireParams(t *testing.T) {
	env := newGateEnv(t, "s-normal", "s-locked")
	env.pred.lock("s-locked")
	ctx := interfaces.WithOperatorOrigin(context.Background(), "operator-1")
	params := map[string]interface{}{"obj": unsortedObjectParam, "num": nonCanonicalNumber}

	for _, tc := range []struct {
		steward   string
		wantChain bool
	}{
		{steward: "s-locked", wantChain: true},
		{steward: "s-normal", wantChain: false},
	} {
		t.Run(tc.steward, func(t *testing.T) {
			sc, _ := signedChainedCommandWithParams(t, tc.steward, params)

			// The internal delivery server's view of the forwarded command.
			forwarded := signedCommandFromProto(signedCommandToProto(sc))
			require.NotNil(t, forwarded)
			_, objIsString := forwarded.Command.Params["obj"].(string)
			require.False(t, objIsString, "the decode must turn the object string into a map, or this test proves nothing")
			_, numIsString := forwarded.Command.Params["num"].(string)
			require.False(t, numIsString, "the decode must turn the number string into a number, or this test proves nothing")

			require.NoError(t, env.server.SendCommand(ctx, forwarded))
			got := recv(t, env, tc.steward)

			assert.Equal(t, unsortedObjectParam, got.RawParams["obj"])
			assert.Equal(t, nonCanonicalNumber, got.RawParams["num"])

			certs, err := cert.ParseCertificateChainFromPEM(sc.SignerChainPEM)
			require.NoError(t, err)
			verifier, err := signature.NewVerifier(&signature.VerifierConfig{CertificatePEM: pemCert(certs[0].Raw)})
			require.NoError(t, err)
			signed, err := types.CommandSigningBytesVersion(&got.Command, got.RawParams, got.Command.SigningPayloadVersion)
			require.NoError(t, err)
			require.NoError(t, verifier.Verify(signed, got.Signature))

			if tc.wantChain {
				assert.Equal(t, sc.SignerChainPEM, got.SignerChainPEM)
			} else {
				assert.Empty(t, got.SignerChainPEM)
				assert.Empty(t, got.Command.SignerChainPEM)
			}
		})
	}
}

func TestSignedCommandToProto_RawParamsCopied(t *testing.T) {
	sig := &signature.ConfigSignature{Algorithm: "rsa-pss-sha256", Signature: "c2ln", KeyFingerprint: "AB"}
	sigJSON, err := json.Marshal(sig)
	require.NoError(t, err)

	raw := map[string]string{"obj": unsortedObjectParam}
	received := &types.SignedCommand{
		Command: types.Command{ID: "fwd-1", Type: types.CommandExecuteScript, StewardID: "s1", Timestamp: time.Now(),
			Params: map[string]interface{}{"obj": map[string]interface{}{"a": float64(2), "b": float64(1)}}},
		Signature: sig,
		RawParams: raw,
	}
	pb := signedCommandToProto(received)
	require.NotNil(t, pb)
	assert.Equal(t, map[string]string{"obj": unsortedObjectParam, sigParamKey: string(sigJSON)}, pb.GetParams())
	assert.NotContains(t, raw, sigParamKey, "the caller's RawParams map is not written to")
	assert.Equal(t, map[string]string{"obj": unsortedObjectParam}, raw)

	built := &types.SignedCommand{
		Command: types.Command{ID: "local-1", Type: types.CommandExecuteScript, StewardID: "s1", Timestamp: time.Now(),
			Params: map[string]interface{}{"obj": map[string]interface{}{"b": 1, "a": 2}}},
	}
	pbBuilt := signedCommandToProto(built)
	require.NotNil(t, pbBuilt)
	assert.Equal(t, map[string]string{"obj": `{"a":2,"b":1}`}, pbBuilt.GetParams())
}
