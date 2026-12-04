// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dpop

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mutation func(h, c map[string]any)

func jwkOf(h map[string]any) map[string]any { return h["jwk"].(map[string]any) }

// TestVerify_RefusesOneChangeToValidProof changes exactly one thing in a
// proof that otherwise verifies, and re-signs it so only that change can
// cause the refusal.
func TestVerify_RefusesOneChangeToValidProof(t *testing.T) {
	k256 := newKey(t, elliptic.P256())
	k384 := newKey(t, elliptic.P384())
	other := newKey(t, elliptic.P256())
	longJTI := strings.Repeat("A", 129)

	cases := []struct {
		name   string
		key    *ecdsa.PrivateKey
		mut    mutation
		exp    func(*Expect)
		reason string
	}{
		{name: "typ other", mut: func(h, c map[string]any) { h["typ"] = "JWT" }, reason: "typ is not"},
		{name: "typ wrong case", mut: func(h, c map[string]any) { h["typ"] = "DPoP+JWT" }, reason: "typ is not"},
		{name: "typ missing", mut: func(h, c map[string]any) { delete(h, "typ") }, reason: "typ missing"},
		{name: "typ not string", mut: func(h, c map[string]any) { h["typ"] = 1 }, reason: "typ is not a string"},
		{name: "alg none", mut: func(h, c map[string]any) { h["alg"] = "none" }, reason: "alg not accepted"},
		{name: "alg HS256", mut: func(h, c map[string]any) { h["alg"] = "HS256" }, reason: "alg not accepted"},
		{name: "alg RS256", mut: func(h, c map[string]any) { h["alg"] = "RS256" }, reason: "alg not accepted"},
		{name: "alg missing", mut: func(h, c map[string]any) { delete(h, "alg") }, reason: "alg missing"},
		{name: "alg ES256 when only ES384 accepted", exp: func(e *Expect) { e.Algorithms = []string{AlgES384} }, reason: "alg not accepted"},
		{name: "algorithms empty", exp: func(e *Expect) { e.Algorithms = nil }, reason: "alg not accepted"},
		{name: "crit present", mut: func(h, c map[string]any) { h["crit"] = []string{"exp"} }, reason: "crit present"},
		{name: "jwk missing", mut: func(h, c map[string]any) { delete(h, "jwk") }, reason: "jwk missing"},
		{name: "jwk not object", mut: func(h, c map[string]any) { h["jwk"] = "x" }, reason: "jwk: not a JSON object"},
		{name: "jwk null", mut: func(h, c map[string]any) { h["jwk"] = nil }, reason: "jwk: not a JSON object"},
		{name: "kty RSA", mut: func(h, c map[string]any) { jwkOf(h)["kty"] = "RSA" }, reason: "kty is not EC"},
		{name: "kty missing", mut: func(h, c map[string]any) { delete(jwkOf(h), "kty") }, reason: "kty is not EC"},
		{name: "crv does not match alg", mut: func(h, c map[string]any) { jwkOf(h)["crv"] = "P-384" }, reason: "crv does not match alg"},
		{name: "crv missing", mut: func(h, c map[string]any) { delete(jwkOf(h), "crv") }, reason: "crv does not match alg"},
		{name: "ES384 alg with P-256 key", mut: func(h, c map[string]any) { h["alg"] = AlgES384 }, reason: "crv does not match alg"},
		{name: "x too short", mut: func(h, c map[string]any) { jwkOf(h)["x"] = b64.EncodeToString(make([]byte, 31)) }, reason: "jwk x has the wrong size"},
		{name: "y too long", mut: func(h, c map[string]any) { jwkOf(h)["y"] = b64.EncodeToString(make([]byte, 33)) }, reason: "jwk y has the wrong size"},
		{name: "x missing", mut: func(h, c map[string]any) { delete(jwkOf(h), "x") }, reason: "x missing"},
		{name: "x padded base64", mut: func(h, c map[string]any) { jwkOf(h)["x"] = jwkOf(h)["x"].(string) + "=" }, reason: "jwk x is not base64url"},
		{name: "point off curve", mut: func(h, c map[string]any) {
			jwkOf(h)["y"] = b64.EncodeToString(append(make([]byte, 31), 1))
		}, reason: "not on the curve"},
		{name: "x with newline inside", mut: func(h, c map[string]any) {
			x := jwkOf(h)["x"].(string)
			jwkOf(h)["x"] = x[:10] + "\n" + x[10:]
		}, reason: "jwk x is not base64url"},
		{name: "jwk d member", mut: func(h, c map[string]any) { jwkOf(h)["d"] = "AAAA" }, reason: "private key material"},
		{name: "jwk p member", mut: func(h, c map[string]any) { jwkOf(h)["p"] = "AAAA" }, reason: "private key material"},
		{name: "jwk k member", mut: func(h, c map[string]any) { jwkOf(h)["k"] = "AAAA" }, reason: "private key material"},
		{name: "htm missing", mut: func(h, c map[string]any) { delete(c, "htm") }, reason: "htm missing"},
		{name: "htm other", mut: func(h, c map[string]any) { c["htm"] = "GET" }, reason: "htm does not match"},
		{name: "htm wrong case", mut: func(h, c map[string]any) { c["htm"] = "post" }, reason: "htm does not match"},
		{name: "htm not string", mut: func(h, c map[string]any) { c["htm"] = 5 }, reason: "htm is not a string"},
		{name: "htu missing", mut: func(h, c map[string]any) { delete(c, "htu") }, reason: "htu missing"},
		{name: "htu other path", mut: func(h, c map[string]any) { c["htu"] = "https://controller.example.com/api/v1/other" }, reason: "htu does not match"},
		{name: "htu other host", mut: func(h, c map[string]any) { c["htu"] = "https://other.example.com/api/v1/sessions" }, reason: "htu does not match"},
		{name: "htu other scheme", mut: func(h, c map[string]any) { c["htu"] = "http://controller.example.com/api/v1/sessions" }, reason: "htu does not match"},
		{name: "htu other port", mut: func(h, c map[string]any) { c["htu"] = "https://controller.example.com:8443/api/v1/sessions" }, reason: "htu does not match"},
		{name: "htu relative", mut: func(h, c map[string]any) { c["htu"] = "/api/v1/sessions" }, reason: "htu does not match"},
		{name: "htu userinfo", mut: func(h, c map[string]any) { c["htu"] = "https://u@controller.example.com/api/v1/sessions" }, reason: "htu does not match"},
		{name: "htu path case", mut: func(h, c map[string]any) { c["htu"] = "https://controller.example.com/API/v1/sessions" }, reason: "htu does not match"},
		{name: "expected url not absolute", exp: func(e *Expect) { e.URL = "/api/v1/sessions" }, reason: "expected url"},
		{name: "expected method empty", exp: func(e *Expect) { e.Method = "" }, reason: "htm does not match"},
		{name: "iat missing", mut: func(h, c map[string]any) { delete(c, "iat") }, reason: "iat missing"},
		{name: "iat string", mut: func(h, c map[string]any) { c["iat"] = "1800000000" }, reason: "iat is not an integer"},
		{name: "iat fractional", mut: func(h, c map[string]any) { c["iat"] = 1800000000.5 }, reason: "iat is not an integer"},
		{name: "iat null", mut: func(h, c map[string]any) { c["iat"] = nil }, reason: "iat is not an integer"},
		{name: "iat 61s old", mut: func(h, c map[string]any) { c["iat"] = testNow.Add(-61 * time.Second).Unix() }, reason: "iat outside the accepted window"},
		{name: "iat 6s ahead", mut: func(h, c map[string]any) { c["iat"] = testNow.Add(6 * time.Second).Unix() }, reason: "iat outside the accepted window"},
		{name: "iat huge", mut: func(h, c map[string]any) { c["iat"] = int64(1) << 62 }, reason: "iat out of range"},
		{name: "jti missing", mut: func(h, c map[string]any) { delete(c, "jti") }, reason: "jti missing"},
		{name: "jti 21 chars", mut: func(h, c map[string]any) { c["jti"] = strings.Repeat("A", 21) }, reason: "jti has the wrong length"},
		{name: "jti 129 chars", mut: func(h, c map[string]any) { c["jti"] = longJTI }, reason: "jti has the wrong length"},
		{name: "jti padded", mut: func(h, c map[string]any) { c["jti"] = strings.Repeat("A", 22) + "==" }, reason: "character outside base64url"},
		{name: "jti plus slash", mut: func(h, c map[string]any) { c["jti"] = strings.Repeat("A", 20) + "+/" }, reason: "character outside base64url"},
		{name: "jti not string", mut: func(h, c map[string]any) { c["jti"] = 1234567890123456 }, reason: "jti is not a string"},
		{name: "ath missing", mut: func(h, c map[string]any) { delete(c, "ath") }, reason: "ath missing"},
		{name: "ath other token", mut: func(h, c map[string]any) { c["ath"] = TokenHash("other") }, reason: "ath does not match"},
		{name: "ath empty", mut: func(h, c map[string]any) { c["ath"] = "" }, reason: "ath does not match"},
		{name: "ath present without token", exp: func(e *Expect) { e.Token = "" }, reason: "ath present"},
		{name: "claims signed by key not in jwk header", key: other, reason: "signature does not verify"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signer := k256
			if tc.key != nil {
				signer = tc.key
			}
			h, c := baseHeader(t, k256), baseClaims(testNow)
			baseline := buildProof(t, signer, h, c)
			if tc.key == nil {
				_, err := Verify(baseline, baseExpect())
				require.NoError(t, err, "baseline must verify")
			}
			if tc.mut != nil {
				tc.mut(h, c)
			}
			exp := baseExpect()
			if tc.exp != nil {
				tc.exp(&exp)
			}
			require.NotEmpty(t, tc.reason)
			requireRefused(t, buildProof(t, signer, h, c), exp, tc.reason)
		})
	}

	t.Run("P-384 baseline verifies and P-256 key under ES384 header is refused", func(t *testing.T) {
		v, err := Verify(buildProof(t, k384, baseHeader(t, k384), baseClaims(testNow)), baseExpect())
		require.NoError(t, err)
		assert.Equal(t, AlgES384, v.Algorithm)
		h := baseHeader(t, k384)
		h["jwk"] = jwkMap(t, &k256.PublicKey)
		// The ES384 header takes its curve from alg, so a P-256 jwk is refused before any signature check.
		requireRefused(t, buildProof(t, k384, h, baseClaims(testNow)), baseExpect(), "crv does not match alg")
	})
	t.Run("ES256 proof refused when only ES384 accepted, ES384 proof accepted", func(t *testing.T) {
		exp := baseExpect()
		exp.Algorithms = []string{AlgES384}
		_, err := Verify(buildProof(t, k384, baseHeader(t, k384), baseClaims(testNow)), exp)
		require.NoError(t, err)
		requireRefused(t, buildProof(t, k256, baseHeader(t, k256), baseClaims(testNow)), exp, "alg not accepted")
	})
}

func TestVerify_IgnoresUnknownMembers(t *testing.T) {
	k := newKey(t, elliptic.P256())
	h, c := baseHeader(t, k), baseClaims(testNow)
	h["kid"] = "whatever"
	jwkOf(h)["use"] = "sig"
	c["extra"] = map[string]any{"a": 1}
	_, err := Verify(buildProof(t, k, h, c), baseExpect())
	assert.NoError(t, err)
}

func TestVerify_RefusesMalformedEnvelope(t *testing.T) {
	k := newKey(t, elliptic.P256())
	good := buildProof(t, k, baseHeader(t, k), baseClaims(testNow))
	_, err := Verify(good, baseExpect())
	require.NoError(t, err, "baseline must verify")
	parts := strings.Split(good, ".")

	nonObject := func(v string) string {
		return b64.EncodeToString([]byte(v))
	}
	sig := func(n int) string { return parts[0] + "." + parts[1] + "." + b64.EncodeToString(make([]byte, n)) }
	cases := map[string]struct{ proof, reason string }{
		"empty":               {"", "not three parts"},
		"one part":            {parts[0], "not three parts"},
		"two parts":           {parts[0] + "." + parts[1], "not three parts"},
		"four parts":          {good + ".AAAA", "not three parts"},
		"empty signature":     {parts[0] + "." + parts[1] + ".", "signature has the wrong size"},
		"padded header":       {parts[0] + "=." + parts[1] + "." + parts[2], "header is not base64url"},
		"standard alphabet":   {parts[0] + "+/." + parts[1] + "." + parts[2], "header is not base64url"},
		"non base64 claims":   {parts[0] + ".!!!." + parts[2], "claims is not base64url"},
		"header array":        {nonObject("[]") + "." + parts[1] + "." + parts[2], "header: not a JSON object"},
		"header null":         {nonObject("null") + "." + parts[1] + "." + parts[2], "header: not a JSON object"},
		"header string":       {nonObject(`"x"`) + "." + parts[1] + "." + parts[2], "header: not a JSON object"},
		"claims array":        {parts[0] + "." + nonObject("[1]") + "." + parts[2], "claims: not a JSON object"},
		"claims null":         {parts[0] + "." + nonObject("null") + "." + parts[2], "claims: not a JSON object"},
		"claims not json":     {parts[0] + "." + nonObject("{") + "." + parts[2], "claims: not a JSON object"},
		"too long":            {good + strings.Repeat("A", 4096), "proof too long"},
		"signature too short": {sig(63), "signature has the wrong size"},
		"signature too long":  {sig(65), "signature has the wrong size"},
		// An all-zero r||s has the right size, so only the verification itself can refuse it.
		"signature zero": {sig(64), "signature does not verify"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) { requireRefused(t, tc.proof, baseExpect(), tc.reason) })
	}
}

// TestVerify_RefusesCharactersOutsideBase64URL covers CR, LF and space, which
// the strict base64 decoder alone would skip or mishandle.
func TestVerify_RefusesCharactersOutsideBase64URL(t *testing.T) {
	k := newKey(t, elliptic.P256())
	good := buildProof(t, k, baseHeader(t, k), baseClaims(testNow))
	_, err := Verify(good, baseExpect())
	require.NoError(t, err, "baseline must verify")
	parts := strings.Split(good, ".")
	names := []string{"header", "claims", "signature"}

	for i, name := range names {
		for _, ins := range []string{"\n", "\r\n", "\r", " ", "\t"} {
			t.Run(name+" "+strings.NewReplacer("\n", "LF", "\r", "CR", " ", "SP", "\t", "TAB").Replace(ins), func(t *testing.T) {
				p := append([]string{}, parts...)
				p[i] = p[i][:10] + ins + p[i][10:]
				requireRefused(t, strings.Join(p, "."), baseExpect(), name+" is not base64url")
			})
		}
	}
}

func TestVerify_RefusesDERSignature(t *testing.T) {
	k := newKey(t, elliptic.P256())
	h, c := baseHeader(t, k), baseClaims(testNow)
	input := jsonPart(t, h) + "." + jsonPart(t, c)
	digest := sum256([]byte(input))
	der, err := k.Sign(rand.Reader, digest, crypto.SHA256)
	require.NoError(t, err)
	_, err = Verify(buildProof(t, k, h, c), baseExpect())
	require.NoError(t, err, "baseline must verify")
	requireRefused(t, input+"."+b64.EncodeToString(der), baseExpect(), "signature has the wrong size")
}

func TestVerify_RefusesTamperedProof(t *testing.T) {
	k := newKey(t, elliptic.P256())
	good := buildProof(t, k, baseHeader(t, k), baseClaims(testNow))
	_, err := Verify(good, baseExpect())
	require.NoError(t, err, "baseline must verify")
	parts := strings.Split(good, ".")

	t.Run("claims changed after signing", func(t *testing.T) {
		c := baseClaims(testNow)
		c["htm"] = "DELETE"
		requireRefused(t, parts[0]+"."+jsonPart(t, c)+"."+parts[2], baseExpect(), "signature does not verify")
	})
	t.Run("signature bit flipped", func(t *testing.T) {
		sig, err := b64.DecodeString(parts[2])
		require.NoError(t, err)
		sig[10] ^= 1
		requireRefused(t, parts[0]+"."+parts[1]+"."+b64.EncodeToString(sig), baseExpect(), "signature does not verify")
	})
	t.Run("signature from another proof", func(t *testing.T) {
		c := baseClaims(testNow)
		c["jti"] = strings.Repeat("B", 32)
		other := buildProof(t, k, baseHeader(t, k), c)
		requireRefused(t, parts[0]+"."+parts[1]+"."+strings.Split(other, ".")[2], baseExpect(), "signature does not verify")
	})
}

func TestVerify_SwappedJWKFailsSignature(t *testing.T) {
	victim := newKey(t, elliptic.P256())
	attacker := newKey(t, elliptic.P256())
	proof := buildProof(t, victim, baseHeader(t, victim), baseClaims(testNow))
	_, err := Verify(proof, baseExpect())
	require.NoError(t, err, "baseline must verify")
	parts := strings.Split(proof, ".")

	h := baseHeader(t, victim)
	h["jwk"] = jwkMap(t, &attacker.PublicKey)
	requireRefused(t, jsonPart(t, h)+"."+parts[1]+"."+parts[2], baseExpect(), "signature does not verify")
}

func TestVerify_TwoKeysGiveTwoThumbprints(t *testing.T) {
	a, b := newKey(t, elliptic.P256()), newKey(t, elliptic.P256())
	req := Request{Method: testMethod, URL: testURL, Token: testToken, Time: testNow}
	pa, err := Sign(a, req)
	require.NoError(t, err)
	pb, err := Sign(b, req)
	require.NoError(t, err)
	va, err := Verify(pa, baseExpect())
	require.NoError(t, err)
	vb, err := Verify(pb, baseExpect())
	require.NoError(t, err)
	assert.NotEqual(t, va.Thumbprint, vb.Thumbprint)
	ta, err := Thumbprint(&a.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, ta, va.Thumbprint)
}

func TestVerify_IssuedAtWindowBoundaries(t *testing.T) {
	k := newKey(t, elliptic.P256())
	cases := []struct {
		offset time.Duration
		ok     bool
	}{
		{-61 * time.Second, false}, {-60 * time.Second, true}, {0, true},
		{5 * time.Second, true}, {6 * time.Second, false},
	}
	for _, tc := range cases {
		proof := buildProof(t, k, baseHeader(t, k), baseClaims(testNow.Add(tc.offset)))
		v, err := Verify(proof, baseExpect())
		if tc.ok {
			require.NoError(t, err, tc.offset.String())
			assert.Equal(t, testNow.Add(tc.offset).Add(MaxAge).Unix(), v.ExpiresAt.Unix())
		} else {
			requireRefused(t, proof, baseExpect(), "iat outside the accepted window")
		}
	}
}

func TestVerify_URLNormalization(t *testing.T) {
	k := newKey(t, elliptic.P256())
	equal := []struct{ proofURL, expURL string }{
		{"HTTPS://Example.COM:443/x?y=1#z", "https://example.com/x"},
		{"https://example.com/x", "https://EXAMPLE.com:443/x?q=2"},
		{"http://example.com:80/x", "http://example.com/x"},
		{"https://example.com", "https://example.com/"},
		{"https://example.com:8443/x", "https://example.com:8443/x?a"},
		{"https://[::1]:443/x", "https://[::1]/x"},
		{"https://example.com/a%2Fb", "https://example.com/a%2Fb"},
	}
	for _, tc := range equal {
		c := baseClaims(testNow)
		c["htu"] = tc.proofURL
		exp := baseExpect()
		exp.URL = tc.expURL
		_, err := Verify(buildProof(t, k, baseHeader(t, k), c), exp)
		assert.NoError(t, err, tc.proofURL+" vs "+tc.expURL)
	}
	different := []struct{ proofURL, expURL string }{
		{"https://example.com/x", "https://example.com/x/"},
		{"https://example.com/a%2Fb", "https://example.com/a/b"},
		{"https://example.com:444/x", "https://example.com/x"},
		{"https://example.com:80/x", "https://example.com/x"},
		{"http://example.com:443/x", "http://example.com/x"},
	}
	for _, tc := range different {
		c := baseClaims(testNow)
		c["htu"] = tc.proofURL
		exp := baseExpect()
		exp.URL = tc.expURL
		requireRefused(t, buildProof(t, k, baseHeader(t, k), c), exp, "htu does not match")
	}
}

func TestVerify_CapturedProofRefusedForOtherMethodOrURL(t *testing.T) {
	k := newKey(t, elliptic.P256())
	captured, err := Sign(k, Request{Method: "GET", URL: "https://controller.example.com/api/v1/a", Token: testToken, Time: testNow})
	require.NoError(t, err)
	exp := baseExpect()
	exp.Method, exp.URL = "GET", "https://controller.example.com/api/v1/a"
	_, err = Verify(captured, exp)
	require.NoError(t, err, "baseline must verify")

	for name, tc := range map[string]struct {
		mutate func(*Expect)
		reason string
	}{
		"other method": {func(e *Expect) { e.Method = "DELETE" }, "htm does not match"},
		"other path":   {func(e *Expect) { e.URL = "https://controller.example.com/api/v1/b" }, "htu does not match"},
		"other host":   {func(e *Expect) { e.URL = "https://evil.example.net/api/v1/a" }, "htu does not match"},
		"other token":  {func(e *Expect) { e.Token = "stolen-different-token" }, "ath does not match"},
		"no token":     {func(e *Expect) { e.Token = "" }, "ath present"},
	} {
		t.Run(name, func(t *testing.T) {
			e := exp
			tc.mutate(&e)
			requireRefused(t, captured, e, tc.reason)
		})
	}
}

func TestVerify_CapturedProofRefusedAfterWindow(t *testing.T) {
	k := newKey(t, elliptic.P256())
	captured, err := Sign(k, Request{Method: testMethod, URL: testURL, Token: testToken, Time: testNow})
	require.NoError(t, err)
	exp := baseExpect()
	exp.Now = testNow.Add(60 * time.Second)
	_, err = Verify(captured, exp)
	require.NoError(t, err, "baseline must verify at the edge of the window")
	exp.Now = testNow.Add(61 * time.Second)
	requireRefused(t, captured, exp, "iat outside the accepted window")
}

func rawJWK(t *testing.T, k *ecdsa.PrivateKey, extra string) string {
	t.Helper()
	m := jwkMap(t, &k.PublicKey)
	return `{"kty":"EC","crv":"P-256","x":"` + m["x"].(string) + `","y":"` + m["y"].(string) + `"` + extra + `}`
}

func rawHeader(alg, jwk string) []byte {
	return []byte(`{"typ":"dpop+jwt",` + alg + `,"jwk":` + jwk + `}`)
}

func rawClaims(overrides map[string]string, extra string) []byte {
	m := map[string]string{
		"htm": `"` + testMethod + `"`, "htu": `"` + testURL + `"`, "iat": strconv.FormatInt(testNow.Unix(), 10),
		"jti": `"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`, "ath": `"` + TokenHash(testToken) + `"`,
	}
	for k, v := range overrides {
		m[k] = v
	}
	return []byte(`{"htm":` + m["htm"] + `,"htu":` + m["htu"] + `,"iat":` + m["iat"] + `,"jti":` + m["jti"] + `,"ath":` + m["ath"] + extra + `}`)
}

func TestVerify_RefusesDuplicateMembers(t *testing.T) {
	k := newKey(t, elliptic.P256())
	goodJWK := rawJWK(t, k, "")
	goodHeader := rawHeader(`"alg":"ES256"`, goodJWK)
	_, err := Verify(signRaw(t, k, goodHeader, rawClaims(nil, "")), baseExpect())
	require.NoError(t, err, "baseline must verify")

	type dup struct{ name, header, claims string }
	var cases []dup
	for _, algs := range []string{`"alg":"ES256","alg":"none"`, `"alg":"none","alg":"ES256"`, `"alg":"ES256","alg":"ES384"`} {
		cases = append(cases, dup{"alg " + algs, string(rawHeader(algs, goodJWK)), string(rawClaims(nil, ""))})
	}
	cases = append(cases, dup{"typ", `{"typ":"dpop+jwt","typ":"dpop+jwt","alg":"ES256","jwk":` + goodJWK + `}`, string(rawClaims(nil, ""))})
	cases = append(cases, dup{"jwk", `{"typ":"dpop+jwt","alg":"ES256","jwk":` + goodJWK + `,"jwk":` + goodJWK + `}`, string(rawClaims(nil, ""))})
	other := jwkMap(t, &newKey(t, elliptic.P256()).PublicKey)
	xs := `,"x":"` + other["x"].(string) + `"`
	cases = append(cases, dup{"jwk x valid then other", string(rawHeader(`"alg":"ES256"`, rawJWK(t, k, xs))), string(rawClaims(nil, ""))})
	m := jwkMap(t, &k.PublicKey)
	before := `{"kty":"EC","crv":"P-256"` + xs + `,"x":"` + m["x"].(string) + `","y":"` + m["y"].(string) + `"}`
	cases = append(cases, dup{"jwk x other then valid", string(rawHeader(`"alg":"ES256"`, before)), string(rawClaims(nil, ""))})
	for _, key := range []string{"htm", "htu", "iat", "jti", "ath"} {
		vals := map[string][2]string{
			"htm": {`"POST"`, `"GET"`}, "htu": {`"` + testURL + `"`, `"https://other.example.com/x"`},
			"iat": {strconv.FormatInt(testNow.Unix(), 10), "1"}, "jti": {`"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"`, `"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"`},
			"ath": {`"` + TokenHash(testToken) + `"`, `"` + TokenHash("x") + `"`},
		}[key]
		cases = append(cases, dup{key + " valid then other", string(rawHeader(`"alg":"ES256"`, goodJWK)), string(rawClaims(nil, `,"`+key+`":`+vals[1]))})
		swapped := rawClaims(map[string]string{key: vals[1]}, `,"`+key+`":`+vals[0])
		cases = append(cases, dup{key + " other then valid", string(rawHeader(`"alg":"ES256"`, goodJWK)), string(swapped)})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireRefused(t, signRaw(t, k, []byte(tc.header), []byte(tc.claims)), baseExpect(), "duplicate member")
		})
	}
}

func TestVerify_RefusesDataAfterObject(t *testing.T) {
	k := newKey(t, elliptic.P256())
	header := rawHeader(`"alg":"ES256"`, rawJWK(t, k, ""))
	claims := rawClaims(nil, "")
	_, err := Verify(signRaw(t, k, header, claims), baseExpect())
	require.NoError(t, err, "baseline must verify")
	requireRefused(t, signRaw(t, k, append(append([]byte{}, header...), []byte(" {}")...), claims), baseExpect(), "header: trailing data")
	requireRefused(t, signRaw(t, k, header, append(append([]byte{}, claims...), []byte("x")...)), baseExpect(), "claims: trailing data")
}
