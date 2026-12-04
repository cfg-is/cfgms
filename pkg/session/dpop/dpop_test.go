// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dpop

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testMethod = "POST"
	testURL    = "https://controller.example.com/api/v1/sessions"
	testToken  = "session-token-value"
)

var testNow = time.Unix(1_800_000_000, 0)

func newKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return k
}

func coordSize(k *ecdsa.PrivateKey) int { return (k.Curve.Params().BitSize + 7) / 8 }

func jwkMap(t *testing.T, pub *ecdsa.PublicKey) map[string]any {
	t.Helper()
	raw, err := pub.Bytes()
	require.NoError(t, err)
	size := (pub.Curve.Params().BitSize + 7) / 8
	return map[string]any{
		"kty": "EC", "crv": pub.Curve.Params().Name,
		"x": b64.EncodeToString(raw[1 : 1+size]), "y": b64.EncodeToString(raw[1+size:]),
	}
}

func baseHeader(t *testing.T, k *ecdsa.PrivateKey) map[string]any {
	t.Helper()
	alg := AlgES256
	if k.Curve == elliptic.P384() {
		alg = AlgES384
	}
	return map[string]any{"typ": "dpop+jwt", "alg": alg, "jwk": jwkMap(t, &k.PublicKey)}
}

func baseClaims(iat time.Time) map[string]any {
	return map[string]any{
		"htm": testMethod, "htu": testURL, "iat": iat.Unix(),
		"jti": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "ath": TokenHash(testToken),
	}
}

func jsonPart(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return b64.EncodeToString(raw)
}

// buildProof signs arbitrary header and claims maps with k, so a test can
// change exactly one thing in an otherwise valid proof.
func buildProof(t *testing.T, k *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	return signRaw(t, k, mustJSON(t, header), mustJSON(t, claims))
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}

// signRaw signs hand-written header and claims JSON, for cases a map cannot
// express such as duplicate member names.
func signRaw(t *testing.T, k *ecdsa.PrivateKey, header, claims []byte) string {
	t.Helper()
	input := b64.EncodeToString(header) + "." + b64.EncodeToString(claims)
	var digest []byte
	if k.Curve == elliptic.P384() {
		d := sha512.Sum384([]byte(input))
		digest = d[:]
	} else {
		d := sha256.Sum256([]byte(input))
		digest = d[:]
	}
	r, s, err := ecdsa.Sign(rand.Reader, k, digest)
	require.NoError(t, err)
	size := coordSize(k)
	sig := make([]byte, 2*size)
	r.FillBytes(sig[:size])
	s.FillBytes(sig[size:])
	return input + "." + b64.EncodeToString(sig)
}

func baseExpect() Expect {
	return Expect{Method: testMethod, URL: testURL, Token: testToken, Now: testNow, Algorithms: []string{AlgES256, AlgES384}}
}

// requireRefused asserts the refusal and the reason text, so a test cannot pass
// because some other check happened to refuse the proof.
func requireRefused(t *testing.T, proof string, exp Expect, reason string) {
	t.Helper()
	v, err := Verify(proof, exp)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidProof)
	assert.Contains(t, err.Error(), reason)
	assert.Nil(t, v)
}

func TestThumbprint_RFC9449Vector(t *testing.T) {
	x, err := b64.DecodeString("l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs")
	require.NoError(t, err)
	y, err := b64.DecodeString("9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA")
	require.NoError(t, err)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	require.NoError(t, err)
	tp, err := Thumbprint(pub)
	require.NoError(t, err)
	assert.Equal(t, "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I", tp)
}

func TestThumbprint_P384Vector(t *testing.T) {
	x, err := b64.DecodeString("qofKIr6LBTeOscce8yCtdG4dO2KLp5uYWfdB4IJUKjhVAvJdv1UpbDpUXjhydgq3")
	require.NoError(t, err)
	y, err := b64.DecodeString("NhfeSpYmLG9dnpi_kpLcKfj0Hb0omhR86doxE7XwuMAKYLHOHX6BnXpDHXyQ6g5f")
	require.NoError(t, err)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), append(append([]byte{4}, x...), y...))
	require.NoError(t, err)
	tp, err := Thumbprint(pub)
	require.NoError(t, err)
	assert.Equal(t, "-W6Wzot_wuerYbKBVKfGEks3iY2EALna-hBqObnPuJE", tp)
}

func TestThumbprint_RejectsUnsupportedKey(t *testing.T) {
	_, err := Thumbprint(nil)
	assert.Error(t, err)
	_, err = Thumbprint(&ecdsa.PublicKey{Curve: elliptic.P521()})
	assert.Error(t, err)
}

func TestAlgorithmFor(t *testing.T) {
	alg, err := AlgorithmFor(&newKey(t, elliptic.P256()).PublicKey)
	require.NoError(t, err)
	assert.Equal(t, AlgES256, alg)
	alg, err = AlgorithmFor(&newKey(t, elliptic.P384()).PublicKey)
	require.NoError(t, err)
	assert.Equal(t, AlgES384, alg)
	_, err = AlgorithmFor(&newKey(t, elliptic.P521()).PublicKey)
	assert.Error(t, err)
	_, err = AlgorithmFor("not a key")
	assert.Error(t, err)
}

func TestTokenHash(t *testing.T) {
	sum := sha256.Sum256([]byte("abc"))
	assert.Equal(t, b64.EncodeToString(sum[:]), TokenHash("abc"))
	assert.Equal(t, "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0", TokenHash("abc"))
}

func TestSignVerify_RoundTrip(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P256(), elliptic.P384()} {
		for _, token := range []string{"", testToken} {
			k := newKey(t, curve)
			proof, err := Sign(k, Request{Method: testMethod, URL: testURL + "?a=b#frag", Token: token, Time: testNow})
			require.NoError(t, err)
			exp := baseExpect()
			exp.Token = token
			v, err := Verify(proof, exp)
			require.NoError(t, err)
			tp, err := Thumbprint(&k.PublicKey)
			require.NoError(t, err)
			alg, err := AlgorithmFor(&k.PublicKey)
			require.NoError(t, err)
			assert.Equal(t, tp, v.Thumbprint)
			assert.Equal(t, alg, v.Algorithm)
			assert.Equal(t, testNow.Unix(), v.IssuedAt.Unix())
			assert.Equal(t, v.IssuedAt.Add(MaxAge), v.ExpiresAt)
			assert.GreaterOrEqual(t, len(v.ID), 22)
		}
	}
}

func TestSign_AthClaimOnlyWithToken(t *testing.T) {
	k := newKey(t, elliptic.P256())
	for _, token := range []string{"", testToken} {
		proof, err := Sign(k, Request{Method: testMethod, URL: testURL, Token: token, Time: testNow})
		require.NoError(t, err)
		raw, err := b64.DecodeString(strings.Split(proof, ".")[1])
		require.NoError(t, err)
		var c map[string]any
		require.NoError(t, json.Unmarshal(raw, &c))
		ath, present := c["ath"]
		assert.Equal(t, token != "", present)
		if present {
			assert.Equal(t, TokenHash(token), ath)
		}
		assert.Equal(t, "https://controller.example.com/api/v1/sessions", c["htu"])
	}
}

type recordingSigner struct {
	key       *ecdsa.PrivateKey
	digestLen int
	hash      crypto.Hash
	calls     int
}

func (r *recordingSigner) Public() crypto.PublicKey { return r.key.Public() }

func (r *recordingSigner) Sign(rd io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	r.calls++
	r.digestLen = len(digest)
	r.hash = opts.HashFunc()
	return r.key.Sign(rd, digest, opts)
}

func TestSign_CustomSignerGetsExpectedDigest(t *testing.T) {
	cases := []struct {
		curve elliptic.Curve
		len   int
		hash  crypto.Hash
	}{{elliptic.P256(), 32, crypto.SHA256}, {elliptic.P384(), 48, crypto.SHA384}}
	for _, tc := range cases {
		s := &recordingSigner{key: newKey(t, tc.curve)}
		proof, err := Sign(s, Request{Method: testMethod, URL: testURL, Time: testNow})
		require.NoError(t, err)
		assert.Equal(t, 1, s.calls)
		assert.Equal(t, tc.len, s.digestLen)
		assert.Equal(t, tc.hash, s.hash)
		exp := baseExpect()
		exp.Token = ""
		_, err = Verify(proof, exp)
		require.NoError(t, err)
	}
}

type fixedSigner struct {
	pub crypto.PublicKey
	sig []byte
	err error
}

func (f fixedSigner) Public() crypto.PublicKey { return f.pub }
func (f fixedSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return f.sig, f.err
}

func TestSign_RefusesBadSigners(t *testing.T) {
	k := newKey(t, elliptic.P256())
	req := Request{Method: testMethod, URL: testURL, Time: testNow}
	validDER, err := k.Sign(rand.Reader, make([]byte, 32), crypto.SHA256)
	require.NoError(t, err)

	cases := map[string]crypto.Signer{
		"nil":            nil,
		"error":          fixedSigner{pub: k.Public(), err: errors.New("hsm offline")},
		"garbage":        fixedSigner{pub: k.Public(), sig: []byte("garbage")},
		"empty":          fixedSigner{pub: k.Public()},
		"trailing bytes": fixedSigner{pub: k.Public(), sig: append(append([]byte{}, validDER...), 0)},
		"raw r||s":       fixedSigner{pub: k.Public(), sig: make([]byte, 64)},
		"zero r and s":   fixedSigner{pub: k.Public(), sig: []byte{0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00}},
		"negative r":     fixedSigner{pub: k.Public(), sig: []byte{0x30, 0x06, 0x02, 0x01, 0xff, 0x02, 0x01, 0x01}},
		"wrong key type": fixedSigner{pub: "nope"},
		"P-521 key":      newKey(t, elliptic.P521()),
	}
	for name, s := range cases {
		t.Run(name, func(t *testing.T) {
			proof, err := Sign(s, req)
			assert.Error(t, err)
			assert.Empty(t, proof)
		})
	}
	_, err = Sign(k, req)
	require.NoError(t, err)
}

func TestSign_RefusesBadRequests(t *testing.T) {
	k := newKey(t, elliptic.P256())
	good := Request{Method: testMethod, URL: testURL, Time: testNow}
	_, err := Sign(k, good)
	require.NoError(t, err)

	bad := map[string]Request{
		"zero time":    {Method: testMethod, URL: testURL},
		"empty method": {URL: testURL, Time: testNow},
		"relative url": {Method: testMethod, URL: "/api/v1/x", Time: testNow},
		"ftp scheme":   {Method: testMethod, URL: "ftp://example.com/x", Time: testNow},
		"no host":      {Method: testMethod, URL: "https:///x", Time: testNow},
		"userinfo":     {Method: testMethod, URL: "https://u:p@example.com/x", Time: testNow},
		"unparsable":   {Method: testMethod, URL: "https://exa mple.com/%zz", Time: testNow},
		"empty url":    {Method: testMethod, Time: testNow},
	}
	for name, req := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := Sign(k, req)
			assert.Error(t, err)
		})
	}
}

func TestSign_JTIDiffersPerProof(t *testing.T) {
	k := newKey(t, elliptic.P256())
	req := Request{Method: testMethod, URL: testURL, Time: testNow}
	exp := baseExpect()
	exp.Token = ""
	p1, err := Sign(k, req)
	require.NoError(t, err)
	p2, err := Sign(k, req)
	require.NoError(t, err)
	v1, err := Verify(p1, exp)
	require.NoError(t, err)
	v2, err := Verify(p2, exp)
	require.NoError(t, err)
	assert.NotEqual(t, v1.ID, v2.ID)
	assert.Len(t, v1.ID, 32)
}
