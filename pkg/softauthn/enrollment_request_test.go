// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package softauthn

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testAccount = "agent-01.example"

func newP256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return k
}

func randomCredentialID(t *testing.T) []byte {
	t.Helper()
	id := make([]byte, 32)
	_, err := rand.Read(id)
	require.NoError(t, err)
	return id
}

func TestKeyFingerprint_KnownVector(t *testing.T) {
	// First 10 bytes of SHA-256("abc"), base32 without padding, computed outside Go.
	assert.Equal(t, "XJ4B-NP4P-AHH6-UQKB", KeyFingerprint([]byte("abc")))
}

func TestEnrollmentRequest_RoundTrip(t *testing.T) {
	key := newP256(t)
	credID := randomCredentialID(t)

	text, built, err := NewEnrollmentRequest(key, testRPID, testAccount, credID)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(text, EnrollmentRequestPrefix))
	assert.Regexp(t, regexp.MustCompile(`^[A-Z2-7]{4}(-[A-Z2-7]{4}){3}$`), built.Fingerprint)

	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)

	parsed, err := ParseEnrollmentRequest(text)
	require.NoError(t, err)
	assert.Equal(t, testRPID, parsed.RPID)
	assert.Equal(t, testAccount, parsed.Account)
	assert.Equal(t, testAccount, built.Account)
	assert.Equal(t, credID, parsed.CredentialID)
	assert.Equal(t, der, parsed.PublicKey)
	assert.Equal(t, KeyFingerprint(der), parsed.Fingerprint)
	assert.Equal(t, built.Fingerprint, parsed.Fingerprint)
}

func TestEnrollmentRequest_HoldsNoPrivateKeyMaterial(t *testing.T) {
	key := newP256(t)
	text, _, err := NewEnrollmentRequest(key, testRPID, testAccount, randomCredentialID(t))
	require.NoError(t, err)

	parts := strings.Split(strings.TrimPrefix(text, EnrollmentRequestPrefix), ".")
	require.Len(t, parts, 2)
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)
	var fields map[string]string
	require.NoError(t, json.Unmarshal(payload, &fields))
	assert.ElementsMatch(t, []string{"rp_id", "account", "credential_id", "public_key"}, keysOf(fields))

	d := key.D.Bytes()
	for _, enc := range []string{
		base64.RawURLEncoding.EncodeToString(d),
		base64.StdEncoding.EncodeToString(d),
	} {
		assert.NotContains(t, text, enc)
		assert.NotContains(t, string(payload), enc)
	}
}

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestEnrollmentRequest_ToleratesWrappedText(t *testing.T) {
	key := newP256(t)
	text, built, err := NewEnrollmentRequest(key, testRPID, testAccount, randomCredentialID(t))
	require.NoError(t, err)

	var wrapped strings.Builder
	for i, r := range text {
		if i > 0 && i%40 == 0 {
			wrapped.WriteString("\r\n  ")
		}
		wrapped.WriteRune(r)
	}
	parsed, err := ParseEnrollmentRequest("\n" + wrapped.String() + "\n")
	require.NoError(t, err)
	assert.Equal(t, built.Fingerprint, parsed.Fingerprint)
}

func TestParseEnrollmentRequest_RefusesTamperedOrMalformed(t *testing.T) {
	key := newP256(t)
	credID := randomCredentialID(t)
	text, _, err := NewEnrollmentRequest(key, testRPID, testAccount, credID)
	require.NoError(t, err)

	signedPart, sigPart, _ := cutLast(text, ".")
	other := newP256(t)

	// A payload that names a different key but keeps the original signature.
	otherDER, err := x509.MarshalPKIXPublicKey(&other.PublicKey)
	require.NoError(t, err)
	swapped := reencode(t, text, func(p *enrollmentPayload) { p.PublicKey = base64.RawURLEncoding.EncodeToString(otherDER) })
	retargeted := reencode(t, text, func(p *enrollmentPayload) { p.RPID = "other.example.test" })
	reaccounted := reencode(t, text, func(p *enrollmentPayload) { p.Account = "someone-else" })
	newCredID := reencode(t, text, func(p *enrollmentPayload) {
		p.CredentialID = base64.RawURLEncoding.EncodeToString(randomCredentialID(t))
	})

	// A request signed by another key than the one it carries.
	otherText, _, err := NewEnrollmentRequest(other, testRPID, testAccount, credID)
	require.NoError(t, err)
	_, otherSig, _ := cutLast(otherText, ".")

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaDER, err := x509.MarshalPKIXPublicKey(&rsaKey.PublicKey)
	require.NoError(t, err)
	rsaPayload := reencode(t, text, func(p *enrollmentPayload) { p.PublicKey = base64.RawURLEncoding.EncodeToString(rsaDER) })

	extraField := EnrollmentRequestPrefix + base64.RawURLEncoding.EncodeToString(
		[]byte(`{"rp_id":"x","account":"a","credential_id":"AA","public_key":"AA","private_key":"AA"}`)) + "." + sigPart

	cases := map[string]string{
		"empty":                  "",
		"no prefix":              strings.TrimPrefix(text, EnrollmentRequestPrefix),
		"wrong version":          strings.Replace(text, "CFGMS-ENROLL-1.", "CFGMS-ENROLL-2.", 1),
		"no signature":           signedPart,
		"empty signature":        signedPart + ".",
		"signature of other key": signedPart + "." + otherSig,
		"swapped public key":     swapped,
		"changed rp id":          retargeted,
		"changed account":        reaccounted,
		"changed credential id":  newCredID,
		"rsa key":                rsaPayload,
		"unknown field":          extraField,
		"payload not base64":     EnrollmentRequestPrefix + "!!!." + sigPart,
		"too long":               text + strings.Repeat("A", MaxEnrollmentRequestLen),
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseEnrollmentRequest(in)
			require.ErrorIs(t, err, ErrEnrollmentRequestInvalid)
			if in != "" {
				assert.NotContains(t, err.Error(), in)
			}
		})
	}
}

// reencode returns text with its payload changed by edit and the original signature kept.
func reencode(t *testing.T, text string, edit func(*enrollmentPayload)) string {
	t.Helper()
	signed, sig, _ := cutLast(text, ".")
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(signed, EnrollmentRequestPrefix))
	require.NoError(t, err)
	var p enrollmentPayload
	require.NoError(t, json.Unmarshal(raw, &p))
	edit(&p)
	out, err := json.Marshal(p)
	require.NoError(t, err)
	return EnrollmentRequestPrefix + base64.RawURLEncoding.EncodeToString(out) + "." + sig
}

func TestNewEnrollmentRequest_RefusesBadInput(t *testing.T) {
	key := newP256(t)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	_, _, err = NewEnrollmentRequest(nil, testRPID, testAccount, randomCredentialID(t))
	assert.Error(t, err)
	_, _, err = NewEnrollmentRequest(rsaKey, testRPID, testAccount, randomCredentialID(t))
	assert.Error(t, err)
	_, _, err = NewEnrollmentRequest(p384, testRPID, testAccount, randomCredentialID(t))
	assert.Error(t, err)
	_, _, err = NewEnrollmentRequest(key, "", testAccount, randomCredentialID(t))
	assert.Error(t, err)
	_, _, err = NewEnrollmentRequest(key, testRPID, testAccount, nil)
	assert.Error(t, err)
	_, _, err = NewEnrollmentRequest(key, testRPID, testAccount, make([]byte, maxCredentialIDLen+1))
	assert.Error(t, err)
}

func TestEnrollmentRequest_MaxCredentialIDFits(t *testing.T) {
	key := newP256(t)
	text, _, err := NewEnrollmentRequest(key, testRPID, testAccount, make([]byte, maxCredentialIDLen))
	require.NoError(t, err)
	_, err = ParseEnrollmentRequest(text)
	require.NoError(t, err)
}

// badEnrollmentAccounts are account names an enrollment request must not carry.
var badEnrollmentAccounts = map[string]string{
	"empty":         "",
	"too long":      strings.Repeat("a", MaxEnrollmentAccountLen+1),
	"space":         "agent 1",
	"tab":           "agent\t1",
	"newline":       "agent\n1",
	"control":       "agent\x001",
	"delete":        "agent\x7f",
	"non-ascii":     "agént",
	"leading space": " agent",
}

func TestNewEnrollmentRequest_AccountName(t *testing.T) {
	key := newP256(t)
	for name, account := range badEnrollmentAccounts {
		t.Run("refused/"+name, func(t *testing.T) {
			_, _, err := NewEnrollmentRequest(key, testRPID, account, randomCredentialID(t))
			assert.Error(t, err)
		})
	}
	t.Run("longest and widest accepted", func(t *testing.T) {
		longest := strings.Repeat("z", MaxEnrollmentAccountLen)
		printable := "!~azAZ09._-@"
		for _, account := range []string{longest, printable} {
			text, _, err := NewEnrollmentRequest(key, testRPID, account, randomCredentialID(t))
			require.NoError(t, err)
			parsed, err := ParseEnrollmentRequest(text)
			require.NoError(t, err)
			assert.Equal(t, account, parsed.Account)
		}
	})
}

// signedEnrollmentText signs payload JSON with key as NewEnrollmentRequest would, so
// the parser's own field checks, not the signature, decide the outcome.
func signedEnrollmentText(t *testing.T, key *ecdsa.PrivateKey, payload []byte) string {
	t.Helper()
	signed := EnrollmentRequestPrefix + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signed))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	require.NoError(t, err)
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestParseEnrollmentRequest_RefusesBadAccount(t *testing.T) {
	key := newP256(t)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	fields := func(account *string) map[string]string {
		m := map[string]string{
			"rp_id":         testRPID,
			"credential_id": base64.RawURLEncoding.EncodeToString(randomCredentialID(t)),
			"public_key":    base64.RawURLEncoding.EncodeToString(der),
		}
		if account != nil {
			m["account"] = *account
		}
		return m
	}

	good := testAccount
	payload, err := json.Marshal(fields(&good))
	require.NoError(t, err)
	_, err = ParseEnrollmentRequest(signedEnrollmentText(t, key, payload))
	require.NoError(t, err, "a correctly signed payload with a good account parses")

	payload, err = json.Marshal(fields(nil))
	require.NoError(t, err)
	_, err = ParseEnrollmentRequest(signedEnrollmentText(t, key, payload))
	require.ErrorIs(t, err, ErrEnrollmentRequestInvalid, "the account is required")

	for name, account := range badEnrollmentAccounts {
		t.Run(name, func(t *testing.T) {
			payload, err := json.Marshal(fields(&account))
			require.NoError(t, err)
			_, err = ParseEnrollmentRequest(signedEnrollmentText(t, key, payload))
			require.ErrorIs(t, err, ErrEnrollmentRequestInvalid)
		})
	}
}
