// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package session_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session"
	"github.com/cfgis/cfgms/pkg/session/dpop"
)

const proofTestURL = "https://controller.example.test/api/v1/stewards"

// signedProof makes a real DPoP proof for a GET of proofTestURL with key and passes it
// through dpop.Verify, as the HTTP layer does before it calls the Manager.
func signedProof(t *testing.T, key *ecdsa.PrivateKey, token string, now time.Time) *session.Proof {
	t.Helper()
	raw, err := dpop.Sign(key, dpop.Request{Method: "GET", URL: proofTestURL, Token: token, Time: now})
	require.NoError(t, err)
	verified, err := dpop.Verify(raw, dpop.Expect{
		Method: "GET", URL: proofTestURL, Token: token, Now: now,
		Algorithms: session.DefaultKeyAlgorithms(),
	})
	require.NoError(t, err)
	return session.ProofOf(verified, token)
}

// TestProofOf_SignedProofOpensOnlyItsOwnSession joins the two halves of device key
// binding with real keys: a session issued for the key of a verified proof validates
// with a later proof from that key, and is refused with a proof from another key and
// with no proof.
func TestProofOf_SignedProofOpensOnlyItsOwnSession(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			now := time.Now()
			clock := func() time.Time { return now }
			cfg := session.DefaultConfig()
			store := session.NewMemStore(cfg, clock)
			t.Cleanup(store.Close)
			mgr := session.NewManager(cfg, store, clock)
			ctx := context.Background()

			deviceKey, err := ecdsa.GenerateKey(curve, rand.Reader)
			require.NoError(t, err)
			otherKey, err := ecdsa.GenerateKey(curve, rand.Reader)
			require.NoError(t, err)

			issuance := signedProof(t, deviceKey, "", now)
			require.NoError(t, mgr.ConsumeProof(ctx, issuance))
			key := issuance.Key()
			wantAlg, err := dpop.AlgorithmFor(&deviceKey.PublicKey)
			require.NoError(t, err)
			require.Equal(t, wantAlg, key.Algorithm)
			sess, token, err := mgr.IssueWith(ctx, session.IssueParams{
				PrincipalID: "admin", ConnectionName: "cfg", TenantID: "root", Key: &key,
			})
			require.NoError(t, err)
			require.Equal(t, key.Thumbprint, sess.KeyThumbprint)

			_, err = mgr.Validate(ctx, token)
			require.ErrorIs(t, err, session.ErrSessionProofInvalid, "the token alone is not enough")

			stolen := session.WithProof(ctx, signedProof(t, otherKey, token, now))
			_, err = mgr.Validate(stolen, token)
			require.ErrorIs(t, err, session.ErrSessionProofInvalid, "a proof from another key")

			owner := session.WithProof(ctx, signedProof(t, deviceKey, token, now))
			got, err := mgr.Validate(owner, token)
			require.NoError(t, err)
			require.Equal(t, sess.ID, got.ID)
		})
	}
}
