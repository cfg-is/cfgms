// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// noSuchProvider is a CNG provider name that no host registers, so opening it
// fails the way a missing or broken provider does.
const noSuchProvider = "CFGMS Test Provider That Does Not Exist"

// withUserKeyProviders sets the order CreateUserKey tries for the rest of the
// test. Tests that call it must not run in parallel.
func withUserKeyProviders(t *testing.T, providers ...string) {
	t.Helper()
	orig := userKeyProviders
	userKeyProviders = providers
	t.Cleanup(func() { userKeyProviders = orig })
}

// createTestUserKey creates a user key and deletes it when the test ends.
func createTestUserKey(t *testing.T) *UserKeySigner {
	t.Helper()
	s, err := CreateUserKey()
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, DeleteUserKey(s.Provider(), s.KeyName())) })
	return s
}

func validUserKeyName(t *testing.T) string {
	t.Helper()
	var b [userKeySuffixBytes]byte
	_, err := rand.Read(b[:])
	require.NoError(t, err)
	return userKeyNamePrefix + hex.EncodeToString(b[:])
}

func TestValidateUserKeyRef(t *testing.T) {
	good := validUserKeyName(t)
	suffix := strings.TrimPrefix(good, userKeyNamePrefix)
	cases := []struct {
		name, provider, keyName string
		ok                      bool
	}{
		{"software provider", softwareKeyStorageProvider, good, true},
		{"platform provider", platformCryptoProvider, good, true},
		{"unknown provider", "Microsoft Smart Card Key Storage Provider", good, false},
		{"empty provider", "", good, false},
		{"device key name", softwareKeyStorageProvider, "cfgms-device-key-" + suffix, false},
		{"missing prefix", softwareKeyStorageProvider, suffix, false},
		{"short suffix", softwareKeyStorageProvider, userKeyNamePrefix + suffix[:30], false},
		{"long suffix", softwareKeyStorageProvider, good + "00", false},
		{"non-hex suffix", softwareKeyStorageProvider, userKeyNamePrefix + strings.Repeat("zz", userKeySuffixBytes), false},
		{"uppercase hex", softwareKeyStorageProvider, userKeyNamePrefix + strings.Repeat("AB", userKeySuffixBytes), false},
		{"path separator", softwareKeyStorageProvider, userKeyNamePrefix + `..\` + suffix[3:], false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateUserKeyRef(tc.provider, tc.keyName)
			if tc.ok {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

// TestUserKey_SoftwareProviderLifecycle creates a key in the Software Key
// Storage Provider, proves it is a non-exportable per-user key that signs, and
// deletes it.
func TestUserKey_SoftwareProviderLifecycle(t *testing.T) {
	withUserKeyProviders(t, softwareKeyStorageProvider)
	s, err := CreateUserKey()
	require.NoError(t, err)
	require.Equal(t, softwareKeyStorageProvider, s.Provider())
	require.NoError(t, validateUserKeyRef(s.Provider(), s.KeyName()))

	c := userKeyConfig(s.Provider())
	require.False(t, c.machine, "user keys carry no machine-key flag")
	requireNotExportable(t, c, s.KeyName())

	opened, err := OpenUserKey(s.Provider(), s.KeyName())
	require.NoError(t, err)
	assert.True(t, s.pub.Equal(opened.Public()), "reopened key has the same public key")

	digest := testDigest(t)
	sig, err := opened.Sign(rand.Reader, digest, crypto.SHA256)
	require.NoError(t, err)
	pub, ok := opened.Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.True(t, ecdsa.VerifyASN1(pub, digest, sig), "signature verifies over the digest")

	require.NoError(t, DeleteUserKey(s.Provider(), s.KeyName()))
	assert.False(t, keyExists(t, c, s.KeyName()), "key is gone after delete")
	assert.NoError(t, DeleteUserKey(s.Provider(), s.KeyName()), "deleting an absent key is not an error")

	_, err = OpenUserKey(s.Provider(), s.KeyName())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

// TestCreateUserKey_SkipsProviderThatCannotOpen proves a provider that cannot
// be opened is passed over for the next one.
func TestCreateUserKey_SkipsProviderThatCannotOpen(t *testing.T) {
	withUserKeyProviders(t, noSuchProvider, softwareKeyStorageProvider)
	s := createTestUserKey(t)
	assert.Equal(t, softwareKeyStorageProvider, s.Provider())
}

// TestCreateUserKey_NoUsableProviderIsUnavailable proves that when every
// provider is passed over the result is ErrUserKeyUnavailable, which callers
// may fall back on.
func TestCreateUserKey_NoUsableProviderIsUnavailable(t *testing.T) {
	withUserKeyProviders(t, noSuchProvider)
	s, err := CreateUserKey()
	require.Error(t, err)
	assert.Nil(t, s)
	assert.True(t, errors.Is(err, ErrUserKeyUnavailable), "got %v", err)
}

// TestUserKey_RefsRejectedBeforeCNG proves a stored reference that is not one
// CreateUserKey makes is refused by both OpenUserKey and DeleteUserKey.
func TestUserKey_RefsRejectedBeforeCNG(t *testing.T) {
	name := validUserKeyName(t)
	for _, ref := range []struct{ provider, keyName string }{
		{"Microsoft Smart Card Key Storage Provider", name},
		{softwareKeyStorageProvider, "cfgms-device-key-0"},
	} {
		_, err := OpenUserKey(ref.provider, ref.keyName)
		assert.Error(t, err, "open %+v", ref)
		assert.Error(t, DeleteUserKey(ref.provider, ref.keyName), "delete %+v", ref)
	}
}

// TestDeleteUserKey_ProviderThatCannotOpenHasNothingToRemove proves delete
// does not wedge on a provider that is gone, as removeCNGKeys does not.
func TestDeleteUserKey_ProviderThatCannotOpenHasNothingToRemove(t *testing.T) {
	withUserKeyProviders(t, noSuchProvider)
	assert.NoError(t, DeleteUserKey(noSuchProvider, validUserKeyName(t)))
}

func TestUserKeySigner_SignRejectsWrongDigest(t *testing.T) {
	withUserKeyProviders(t, softwareKeyStorageProvider)
	s := createTestUserKey(t)
	d := sha256.Sum256([]byte("x"))

	_, err := s.Sign(rand.Reader, d[:], crypto.SHA384)
	assert.Error(t, err, "non-SHA-256 hash refused")
	_, err = s.Sign(rand.Reader, d[:], nil)
	assert.Error(t, err, "nil opts refused")
	_, err = s.Sign(rand.Reader, d[:31], crypto.SHA256)
	assert.Error(t, err, "short digest refused")
}

// curveCase is one curve a platform user key may have, with the digest it signs.
type curveCase struct {
	name  string
	curve elliptic.Curve
	hash  crypto.Hash
	alg   string
}

var userKeyCurves = []curveCase{
	{"P-256", elliptic.P256(), crypto.SHA256, dpop.AlgES256},
	{"P-384", elliptic.P384(), crypto.SHA384, dpop.AlgES384},
}

func (c curveCase) digest(msg []byte) []byte {
	if c.hash == crypto.SHA384 {
		d := sha512.Sum384(msg)
		return d[:]
	}
	d := sha256.Sum256(msg)
	return d[:]
}

// createCurveKeyIn creates a user key on curve in provider through
// createUserKeyIn, the function CreatePlatformUserKey uses, and deletes it when
// the test ends.
func createCurveKeyIn(t *testing.T, provider string, curve elliptic.Curve) *UserKeySigner {
	t.Helper()
	c := userKeyConfig(provider)
	c.curve = curve
	s, err := createUserKeyIn(c, validUserKeyName(t))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, DeleteUserKey(s.Provider(), s.KeyName())) })
	return s
}

// TestPlatformUserKey_SoftwareProviderCurves runs the curve-parameterised CNG
// code of CreatePlatformUserKey against the Software Key Storage Provider, which
// every host has, for P-256 and P-384: create with self-test, reopen, sign the
// curve's digest, refuse other digests, delete.
func TestPlatformUserKey_SoftwareProviderCurves(t *testing.T) {
	for _, tc := range userKeyCurves {
		t.Run(tc.name, func(t *testing.T) {
			s := createCurveKeyIn(t, softwareKeyStorageProvider, tc.curve)
			pub, ok := s.Public().(*ecdsa.PublicKey)
			require.True(t, ok)
			assert.Equal(t, tc.curve, pub.Curve)
			require.NoError(t, validateUserKeyRef(s.Provider(), s.KeyName()))
			c := userKeyConfig(s.Provider())
			requireNotExportable(t, c, s.KeyName())

			opened, err := OpenUserKey(s.Provider(), s.KeyName())
			require.NoError(t, err)
			assert.True(t, pub.Equal(opened.Public()), "reopened key has the same public key")

			digest := tc.digest([]byte("platform user key " + tc.name))
			sig, err := opened.Sign(rand.Reader, digest, tc.hash)
			require.NoError(t, err)
			assert.True(t, ecdsa.VerifyASN1(pub, digest, sig), "signature verifies over the digest")

			_, err = opened.Sign(rand.Reader, digest[:len(digest)-1], tc.hash)
			assert.Error(t, err, "short digest refused")
			_, err = opened.Sign(rand.Reader, append(append([]byte(nil), digest...), 0), tc.hash)
			assert.Error(t, err, "long digest refused")
			for _, other := range userKeyCurves {
				if other.hash != tc.hash {
					_, err = opened.Sign(rand.Reader, other.digest([]byte("x")), other.hash)
					assert.Error(t, err, "%s digest refused", other.hash)
				}
			}
			_, err = opened.Sign(rand.Reader, digest, nil)
			assert.Error(t, err, "nil opts refused")

			require.NoError(t, DeleteUserKey(s.Provider(), s.KeyName()))
			assert.False(t, keyExists(t, c, s.KeyName()), "key is gone after delete")
			assert.NoError(t, DeleteUserKey(s.Provider(), s.KeyName()), "deleting an absent key is not an error")
		})
	}
}

// TestPlatformUserKey_DPoPRoundTrip makes a DPoP proof with a CNG user key of
// each curve and verifies it with the production verifier.
func TestPlatformUserKey_DPoPRoundTrip(t *testing.T) {
	for _, tc := range userKeyCurves {
		t.Run(tc.name, func(t *testing.T) {
			s := createCurveKeyIn(t, softwareKeyStorageProvider, tc.curve)
			now := time.Now()
			proof, err := dpop.Sign(s, dpop.Request{Method: "POST", URL: "https://c.example.test/api/v1/x", Token: "tok", Time: now})
			require.NoError(t, err)
			verified, err := dpop.Verify(proof, dpop.Expect{
				Method: "POST", URL: "https://c.example.test/api/v1/x", Token: "tok", Now: now,
				Algorithms: []string{dpop.AlgES384, dpop.AlgES256},
			})
			require.NoError(t, err)
			assert.Equal(t, tc.alg, verified.Algorithm)
			pub, ok := s.Public().(*ecdsa.PublicKey)
			require.True(t, ok)
			want, err := dpop.Thumbprint(pub)
			require.NoError(t, err)
			assert.Equal(t, want, verified.Thumbprint)
		})
	}
}

// platformKeyAbsent reports whether the Platform Crypto Provider holds no key
// named name: the provider does not open, or the key does not or cannot exist.
func platformKeyAbsent(t *testing.T, name string) bool {
	t.Helper()
	c := userKeyConfig(platformCryptoProvider)
	prov, err := openProvider(c.provider)
	if err != nil {
		return true
	}
	defer freeObject(prov)
	h, err := c.openKey(prov, name)
	if err == nil {
		freeObject(h)
		return false
	}
	return keyCannotExist(err)
}

// TestCreatePlatformUserKey_NoTPMIsUnavailable proves that on a host without a
// TPM (the CI runner) a platform user key is ErrUserKeyUnavailable, for either
// curve, and that no key is left in the provider. On a host with a TPM the key
// is created and deleted again.
func TestCreatePlatformUserKey_NoTPMIsUnavailable(t *testing.T) {
	for _, tc := range userKeyCurves {
		t.Run(tc.name, func(t *testing.T) {
			s, err := CreatePlatformUserKey(tc.curve)
			if err == nil {
				t.Logf("the platform key store holds %s keys on this host", tc.name)
				assert.Equal(t, platformCryptoProvider, s.Provider())
				pub, ok := s.Public().(*ecdsa.PublicKey)
				require.True(t, ok)
				digest := tc.digest([]byte("platform key on this host"))
				sig, sErr := s.Sign(rand.Reader, digest, tc.hash)
				require.NoError(t, sErr)
				assert.True(t, ecdsa.VerifyASN1(pub, digest, sig))
				require.NoError(t, DeleteUserKey(s.Provider(), s.KeyName()))
				assert.True(t, platformKeyAbsent(t, s.KeyName()), "key is gone after delete")
				return
			}
			if tpmPresent() {
				t.Logf("TPM present; CreatePlatformUserKey(%s): %v", tc.name, err)
				return
			}
			require.Error(t, err)
			assert.Nil(t, s)
			assert.True(t, errors.Is(err, ErrUserKeyUnavailable), "got %v", err)

			// The same creation path with a known name leaves no key behind.
			c := userKeyConfig(platformCryptoProvider)
			c.curve = tc.curve
			name := validUserKeyName(t)
			_, err = createUserKeyIn(c, name)
			require.Error(t, err)
			assert.True(t, errors.Is(classifyPlatformKeyError(err), ErrUserKeyUnavailable), "got %v", err)
			assert.True(t, platformKeyAbsent(t, name), "no key is left in the Platform Crypto Provider")
		})
	}
}

func TestCreatePlatformUserKey_UnknownCurveRefused(t *testing.T) {
	s, err := CreatePlatformUserKey(elliptic.P224())
	require.Error(t, err)
	assert.Nil(t, s)
	assert.True(t, errors.Is(err, ErrUserKeyCurveUnsupported), "got %v", err)
}

// TestClassifyPlatformKeyError proves which failures are unavailable, which an
// unsupported curve, and that anything else is returned as it is. Without a TPM
// every failure is unavailable.
func TestClassifyPlatformKeyError(t *testing.T) {
	status := func(s uint32) error { return &cngStatusError{op: "NCryptFinalizeKey", status: s} }
	opened := &providerOpenError{err: status(0x80090017)}
	assert.True(t, errors.Is(classifyPlatformKeyError(opened), ErrUserKeyUnavailable))
	assert.True(t, errors.Is(classifyPlatformKeyError(status(tbsETPMNotFound)), ErrUserKeyUnavailable))
	assert.True(t, errors.Is(classifyPlatformKeyError(status(nteDeviceNotReady)), ErrUserKeyUnavailable))

	generic := status(0x80090027) // NTE_INVALID_PARAMETER
	if !tpmPresent() {
		assert.True(t, errors.Is(classifyPlatformKeyError(status(nteNotSupported)), ErrUserKeyUnavailable))
		assert.True(t, errors.Is(classifyPlatformKeyError(generic), ErrUserKeyUnavailable))
		return
	}
	for _, s := range []uint32{nteNotSupported, nteBadAlgID, tpm20ECurve} {
		err := classifyPlatformKeyError(status(s))
		assert.True(t, errors.Is(err, ErrUserKeyCurveUnsupported), "0x%08X: %v", s, err)
		assert.False(t, errors.Is(err, ErrUserKeyUnavailable), "0x%08X", s)
	}
	err := classifyPlatformKeyError(generic)
	assert.Equal(t, generic, err, "an unclassified failure is returned as it is")
}
