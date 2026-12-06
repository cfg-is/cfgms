// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux && cgo

package tpmkey_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session/dpop"
	"github.com/cfgis/cfgms/pkg/softauthn/tpmkey"
	"github.com/cfgis/cfgms/pkg/softauthn/tpmkey/tpmkeytest"
)

func sha384(msg string) []byte {
	d := sha512.Sum384([]byte(msg))
	return d[:]
}

func sha256Digest(msg string) []byte {
	d := sha256.Sum256([]byte(msg))
	return d[:]
}

func TestCreateSigningKeyP384SignsAndVerifies(t *testing.T) {
	tpm := tpmkeytest.Start(t, tpmkeytest.Options{})
	blobs, pub, err := tpmkey.CreateSigningKey(tpm, elliptic.P384())
	require.NoError(t, err)
	assert.Equal(t, "P-384", pub.Curve.Params().Name)

	attrs := keyAttributes(t, blobs.Public)
	assert.True(t, attrs.FixedTPM)
	assert.True(t, attrs.FixedParent)
	assert.True(t, attrs.SensitiveDataOrigin)

	fromBlob, err := tpmkey.SigningPublicKey(blobs.Public)
	require.NoError(t, err)
	assert.True(t, pub.Equal(fromBlob))

	signer, err := tpmkey.OpenSigningKey(tpm, blobs)
	require.NoError(t, err)
	assert.True(t, pub.Equal(signer.Public()))

	for i := 0; i < 20; i++ {
		digest := sha384("message")
		sig, sErr := signer.Sign(rand.Reader, digest, crypto.SHA384)
		require.NoError(t, sErr)
		assert.True(t, ecdsa.VerifyASN1(pub, digest, sig), "signature %d verifies", i)
		assert.False(t, ecdsa.VerifyASN1(pub, sha384("other"), sig))
	}
	assert.Zero(t, transientHandles(t, tpm), "every transient handle must be flushed")
}

func TestAuthenticatorFormsRefuseP384(t *testing.T) {
	tpm := tpmkeytest.Start(t, tpmkeytest.Options{})
	blobs, _, err := tpmkey.CreateSigningKey(tpm, elliptic.P384())
	require.NoError(t, err)

	_, err = tpmkey.PublicKey(blobs.Public)
	require.Error(t, err, "the P-256-only form must still refuse a P-384 key")
	_, err = tpmkey.Open(tpm, blobs)
	require.Error(t, err)
}

func TestCreateSigningKeyP256MatchesCreate(t *testing.T) {
	tpm := tpmkeytest.Start(t, tpmkeytest.Options{})
	blobs, pub, err := tpmkey.CreateSigningKey(tpm, elliptic.P256())
	require.NoError(t, err)
	assert.Equal(t, "P-256", pub.Curve.Params().Name)

	for _, open := range []func() (crypto.Signer, error){
		func() (crypto.Signer, error) { return tpmkey.Open(tpm, blobs) },
		func() (crypto.Signer, error) { return tpmkey.OpenSigningKey(tpm, blobs) },
	} {
		signer, oErr := open()
		require.NoError(t, oErr)
		digest := sha256Digest("message")
		sig, sErr := signer.Sign(rand.Reader, digest, crypto.SHA256)
		require.NoError(t, sErr)
		assert.True(t, ecdsa.VerifyASN1(pub, digest, sig))
	}
	_, err = tpmkey.PublicKey(blobs.Public)
	require.NoError(t, err)
}

func TestSigningKeyRefusesWrongDigest(t *testing.T) {
	tpm := tpmkeytest.Start(t, tpmkeytest.Options{})
	for _, tc := range []struct {
		curve  elliptic.Curve
		digest []byte
		opts   crypto.SignerOpts
		ok     bool
	}{
		{elliptic.P384(), sha256Digest("m"), crypto.SHA256, false},
		{elliptic.P384(), sha256Digest("m"), crypto.SHA384, false},
		{elliptic.P384(), sha384("m"), nil, false},
		{elliptic.P384(), sha384("m"), crypto.SHA256, false},
		{elliptic.P384(), sha384("m"), crypto.SHA512, false},
		{elliptic.P384(), sha384("m"), crypto.SHA384, true},
		{elliptic.P256(), sha384("m"), crypto.SHA384, false},
		{elliptic.P256(), sha256Digest("m"), crypto.SHA384, false},
		{elliptic.P256(), sha256Digest("m"), nil, false},
		{elliptic.P256(), sha256Digest("m"), crypto.SHA256, true},
	} {
		blobs, _, err := tpmkey.CreateSigningKey(tpm, tc.curve)
		require.NoError(t, err)
		signer, err := tpmkey.OpenSigningKey(tpm, blobs)
		require.NoError(t, err)
		sig, err := signer.Sign(rand.Reader, tc.digest, tc.opts)
		if tc.ok {
			require.NoError(t, err)
			continue
		}
		require.Error(t, err, "%s key, %d-byte digest, opts %v", tc.curve.Params().Name, len(tc.digest), tc.opts)
		assert.Empty(t, sig)
	}
}

func TestCreateSigningKeyRefusesOtherCurves(t *testing.T) {
	tpm := tpmkeytest.Start(t, tpmkeytest.Options{})
	_, _, err := tpmkey.CreateSigningKey(tpm, elliptic.P521())
	require.Error(t, err)
	assert.False(t, errors.Is(err, tpmkey.ErrCurveUnsupported), "an unsupported argument is not a TPM answer")
	assert.Zero(t, transientHandles(t, tpm))
}

// curveRewriter sends every command to the real simulator, but changes the curve
// of a P-384 signing key template in a TPM2_Create command to one the simulator
// does not implement. The error it gets back is the simulator's own.
type curveRewriter struct {
	*tpmkeytest.TPM
	curve tpm2.TPMECCCurve
	hits  int
}

// template tail of the key: ECDSA, SHA-384, P-384, null KDF.
var p384Tail = []byte{0x00, 0x18, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x10}

func (c *curveRewriter) Send(in []byte) ([]byte, error) {
	if i := bytes.Index(in, p384Tail); i >= 0 {
		in = append([]byte(nil), in...)
		in[i+4], in[i+5] = byte(c.curve>>8), byte(c.curve)
		c.hits++
	}
	return c.TPM.Send(in)
}

func TestCreateSigningKeyReportsUnsupportedCurve(t *testing.T) {
	tpm := tpmkeytest.Start(t, tpmkeytest.Options{})
	rw := &curveRewriter{TPM: tpm, curve: tpm2.TPMECCBNP638}
	_, _, err := tpmkey.CreateSigningKey(rw, elliptic.P384())
	require.Equal(t, 1, rw.hits, "the Create command carried the P-384 template")
	require.Error(t, err)
	assert.ErrorIs(t, err, tpmkey.ErrCurveUnsupported)
	assert.ErrorIs(t, err, tpm2.TPMRCCurve, "the TPM's own response code stays in the chain")
	assert.Zero(t, transientHandles(t, tpm))

	// Any other TPM failure is not reported as an unsupported curve.
	_, _, err = tpmkey.CreateSigningKey(failingTPM{}, elliptic.P384())
	require.Error(t, err)
	assert.False(t, errors.Is(err, tpmkey.ErrCurveUnsupported))
}

// failingTPM is a transport that is gone: every command fails.
type failingTPM struct{}

func (failingTPM) Send([]byte) ([]byte, error) { return nil, errors.New("device is gone") }
func (failingTPM) Close() error                { return nil }

func TestDPoPRoundTripWithTPMKeys(t *testing.T) {
	tpm := tpmkeytest.Start(t, tpmkeytest.Options{})
	for _, tc := range []struct {
		curve elliptic.Curve
		alg   string
	}{
		{elliptic.P384(), dpop.AlgES384},
		{elliptic.P256(), dpop.AlgES256},
	} {
		blobs, pub, err := tpmkey.CreateSigningKey(tpm, tc.curve)
		require.NoError(t, err)
		signer, err := tpmkey.OpenSigningKey(tpm, blobs)
		require.NoError(t, err)

		now := time.Now()
		const url = "https://controller.acme-corp.example/api/v1/x"
		proof, err := dpop.Sign(signer, dpop.Request{Method: "GET", URL: url, Token: "", Time: now})
		require.NoError(t, err)
		v, err := dpop.Verify(proof, dpop.Expect{
			Method: "GET", URL: url, Now: now,
			Algorithms: []string{dpop.AlgES384, dpop.AlgES256},
		})
		require.NoError(t, err)
		assert.Equal(t, tc.alg, v.Algorithm)
		want, err := dpop.Thumbprint(pub)
		require.NoError(t, err)
		assert.Equal(t, want, v.Thumbprint)
	}
}

func TestMismatchedBlobsAreRefused(t *testing.T) {
	tpm := tpmkeytest.Start(t, tpmkeytest.Options{})
	b384, _, err := tpmkey.CreateSigningKey(tpm, elliptic.P384())
	require.NoError(t, err)
	b256, _, err := tpmkey.CreateSigningKey(tpm, elliptic.P256())
	require.NoError(t, err)

	for _, tc := range []struct {
		name   string
		mixed  tpmkey.Blobs
		digest []byte
		hash   crypto.Hash
	}{
		{"P-384 public, P-256 private", tpmkey.Blobs{Public: b384.Public, Private: b256.Private}, sha384("m"), crypto.SHA384},
		{"P-256 public, P-384 private", tpmkey.Blobs{Public: b256.Public, Private: b384.Private}, sha256Digest("m"), crypto.SHA256},
	} {
		signer, oErr := tpmkey.OpenSigningKey(tpm, tc.mixed)
		if oErr != nil {
			continue // refused at Open
		}
		sig, sErr := signer.Sign(rand.Reader, tc.digest, tc.hash)
		require.Error(t, sErr, tc.name)
		assert.Empty(t, sig, tc.name)
	}
	assert.Zero(t, transientHandles(t, tpm))
}

func TestOpenSigningKeyRefusesBadBlobs(t *testing.T) {
	tpm := tpmkeytest.Start(t, tpmkeytest.Options{})
	_, err := tpmkey.OpenSigningKey(tpm, tpmkey.Blobs{Public: []byte("garbage")})
	require.Error(t, err)

	// A P-521 key is neither P-256 nor P-384.
	prim, err := tpm2.CreatePrimary{PrimaryHandle: tpm2.TPMRHOwner, InPublic: tpm2.New2B(tpm2.ECCSRKTemplate)}.Execute(tpm)
	require.NoError(t, err)
	defer func() { _, _ = tpm2.FlushContext{FlushHandle: prim.ObjectHandle}.Execute(tpm) }()
	tmpl := tpm2.ECCSRKTemplate
	tmpl.Parameters = tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
		Symmetric: tpm2.TPMTSymDefObject{Algorithm: tpm2.TPMAlgNull},
		Scheme:    tpm2.TPMTECCScheme{Scheme: tpm2.TPMAlgNull},
		CurveID:   tpm2.TPMECCNistP521,
	})
	pub521 := tpm2.Marshal(tpm2.New2B(tmpl))
	_, err = tpmkey.SigningPublicKey(pub521)
	require.Error(t, err)
	_, err = tpmkey.PublicKey(pub521)
	require.Error(t, err)
}

// The simulator is a process-wide singleton with a fixed seed, so a second
// instance is not a different TPM. Clearing the TPM replaces its storage seed,
// which is what makes blobs from another TPM unusable here.
func TestBlobsDoNotLoadAfterStorageSeedChanges(t *testing.T) {
	tpm := tpmkeytest.Start(t, tpmkeytest.Options{})
	blobs, _, err := tpmkey.CreateSigningKey(tpm, elliptic.P384())
	require.NoError(t, err)
	signer, err := tpmkey.OpenSigningKey(tpm, blobs)
	require.NoError(t, err)
	_, err = signer.Sign(rand.Reader, sha384("m"), crypto.SHA384)
	require.NoError(t, err, "the blobs sign on the TPM that made them")

	_, err = tpm2.Clear{AuthHandle: tpm2.TPMRHPlatform}.Execute(tpm)
	require.NoError(t, err)

	sig, err := signer.Sign(rand.Reader, sha384("m"), crypto.SHA384)
	require.Error(t, err, "blobs wrapped under another storage seed must not sign")
	assert.Empty(t, sig)
}
