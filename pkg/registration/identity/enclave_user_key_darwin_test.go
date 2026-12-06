// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build darwin

package identity

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// countSecAPICalls makes enclaveSecAPI count its calls (it still resolves the real
// framework) for the rest of the test.
func countSecAPICalls(t *testing.T) *int {
	t.Helper()
	orig := enclaveSecAPI
	calls := 0
	enclaveSecAPI = func() (*secAPI, error) {
		calls++
		return orig()
	}
	t.Cleanup(func() { enclaveSecAPI = orig })
	return &calls
}

// recordEnclaveTags records every tag CreateEnclaveUserKey generates.
func recordEnclaveTags(t *testing.T) *[]string {
	t.Helper()
	orig := newEnclaveTag
	var tags []string
	newEnclaveTag = func() (string, error) {
		tag, err := orig()
		tags = append(tags, tag)
		return tag, err
	}
	t.Cleanup(func() { newEnclaveTag = orig })
	return &tags
}

// enclaveUsable reports whether this host can make a Secure Enclave session key.
// The strict assertions about an absent key hold on such a host. A host that
// cannot make one (a CI virtual machine) may answer a lookup with a status the
// code does not classify; cfg never stores an enclave key reference there.
func enclaveUsable(t *testing.T) bool {
	t.Helper()
	k, err := CreateEnclaveUserKey()
	if err != nil {
		return false
	}
	require.NoError(t, DeleteEnclaveUserKey(k.Tag()))
	return true
}

// assertNoEnclaveKey asserts no key is stored under tag. A host that cannot hold a
// Secure Enclave key answers the lookup with a "cannot exist" status; when usable
// is false any Security framework status is accepted, since no key can be there.
func assertNoEnclaveKey(t *testing.T, api *secAPI, tag string, usable bool) {
	t.Helper()
	key, err := api.lookup(enclaveUserClass(tag), tag)
	if err != nil {
		if usable {
			assert.True(t, keyCannotExist(err), "lookup of %s: %v", tag, err)
			return
		}
		var se *osStatusError
		assert.ErrorAs(t, err, &se, "lookup of %s: %v", tag, err)
		return
	}
	if key != 0 {
		api.cfRelease(key)
	}
	assert.Zero(t, key, "no key may remain under %s", tag)
}

func TestEnclaveUserKey_GeneratedTagIsValid(t *testing.T) {
	a, err := randomEnclaveTag()
	require.NoError(t, err)
	b, err := randomEnclaveTag()
	require.NoError(t, err)
	assert.NoError(t, validateEnclaveTag(a))
	assert.NotEqual(t, a, b)
	assert.Len(t, a, len(EnclaveUserKeyTagPrefix)+32)
}

func TestEnclaveUserKey_MalformedTagsRefusedBeforeSecurityCall(t *testing.T) {
	hex32 := strings.Repeat("0123456789abcdef", 2)
	for name, tag := range map[string]string{
		"empty":           "",
		"prefix only":     EnclaveUserKeyTagPrefix,
		"wrong prefix":    "io.cfgms.cfg.session-keys." + hex32,
		"steward tag":     secureEnclaveTag,
		"steward pending": secureEnclaveTag + pendingSuffix,
		"upper-case hex":  EnclaveUserKeyTagPrefix + strings.ToUpper(hex32),
		"31 characters":   EnclaveUserKeyTagPrefix + hex32[:31],
		"33 characters":   EnclaveUserKeyTagPrefix + hex32 + "a",
		"non-hex":         EnclaveUserKeyTagPrefix + "g" + hex32[1:],
		"trailing suffix": EnclaveUserKeyTagPrefix + hex32 + pendingSuffix,
		"leading space":   " " + EnclaveUserKeyTagPrefix + hex32,
		"multi-byte rune": EnclaveUserKeyTagPrefix + "é" + hex32[2:],
		"prefix twice":    EnclaveUserKeyTagPrefix + EnclaveUserKeyTagPrefix,
	} {
		t.Run(name, func(t *testing.T) {
			calls := countSecAPICalls(t)
			k, err := OpenEnclaveUserKey(tag)
			assert.Nil(t, k)
			assert.ErrorIs(t, err, errEnclaveTag)
			assert.ErrorIs(t, DeleteEnclaveUserKey(tag), errEnclaveTag)
			assert.Zero(t, *calls, "a malformed tag must be refused before any Security call")
		})
	}
}

func TestEnclaveUserKey_AbsentKey(t *testing.T) {
	api := mustAPI(t)
	usable := enclaveUsable(t)
	tag, err := randomEnclaveTag()
	require.NoError(t, err)

	err = DeleteEnclaveUserKey(tag)
	if usable {
		assert.NoError(t, err, "deleting a key that does not exist is not an error")
	} else if err != nil {
		// Only a status the code does not classify may surface on a host that
		// cannot hold the key; the classified ones are not an error.
		var se *osStatusError
		require.ErrorAs(t, err, &se)
		assert.False(t, keyCannotExist(err), "a classified status must not be an error: %v", err)
		t.Logf("delete on a host without a usable Secure Enclave: %v", err)
	}

	k, err := OpenEnclaveUserKey(tag)
	assert.Nil(t, k)
	require.Error(t, err)
	if !errors.Is(err, ErrEnclaveUserKeyNotFound) {
		var se *osStatusError
		require.ErrorAs(t, err, &se, "a key that is not there is not-found, or the host cannot hold one")
		if usable {
			assert.True(t, keyCannotExist(err), "unexpected status: %v", err)
		}
	}
	assertNoEnclaveKey(t, api, tag, usable)
}

// CreateEnclaveUserKey either succeeds, and the key signs, reopens by tag and is
// deleted, or fails with any error (a host without a usable Secure Enclave may answer
// with a status the code does not classify; cfg then uses its software key) and
// leaves no key under a session-key tag.
func TestEnclaveUserKey_CreateSucceedsOrLeavesNothing(t *testing.T) {
	api := mustAPI(t)
	tags := recordEnclaveTags(t)
	t.Cleanup(func() {
		for _, tag := range *tags {
			_ = DeleteEnclaveUserKey(tag)
		}
	})

	k, err := CreateEnclaveUserKey()
	if err != nil {
		t.Logf("Secure Enclave session key not obtainable on this host: %v", err)
		assert.Nil(t, k)
		for _, tag := range *tags {
			assertNoEnclaveKey(t, api, tag, false)
		}
		return
	}
	require.Len(t, *tags, 1)
	tag := (*tags)[0]

	t.Log("Secure Enclave session key obtained; running lifecycle")
	assert.Equal(t, tag, k.Tag())
	pub, ok := k.Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	digest := sha256.Sum256([]byte("session proof"))
	sig, err := k.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	assert.True(t, ecdsa.VerifyASN1(pub, digest[:], sig))

	again, err := OpenEnclaveUserKey(tag)
	require.NoError(t, err)
	assert.True(t, pub.Equal(again.Public()))
	sig, err = again.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	assert.True(t, ecdsa.VerifyASN1(pub, digest[:], sig))

	require.NoError(t, DeleteEnclaveUserKey(tag))
	_, err = OpenEnclaveUserKey(tag)
	assert.ErrorIs(t, err, ErrEnclaveUserKeyNotFound)
	assertNoEnclaveKey(t, api, tag, true)
}

// softwareEnclaveUserKey wraps a non-persistent Keychain software key in an
// EnclaveUserKey: the same SecKey sign path, without the enclave.
func softwareEnclaveUserKey(t *testing.T) *EnclaveUserKey {
	t.Helper()
	api := mustAPI(t)
	c := softwareClass(t, false)
	key, err := api.create(c, c.tag)
	require.NoError(t, err)
	pub, err := api.publicKey(key)
	if err != nil {
		api.cfRelease(key)
	}
	require.NoError(t, err)
	return newEnclaveUserKey(api, key, pub, c.tag)
}

func TestEnclaveUserKey_SignsDPoPProof(t *testing.T) {
	k := softwareEnclaveUserKey(t)
	now := time.Now()
	req := dpop.Request{Method: "POST", URL: "https://c.example.test/api/v1/x", Token: "tok", Time: now}
	proof, err := dpop.Sign(k, req)
	require.NoError(t, err)
	verified, err := dpop.Verify(proof, dpop.Expect{
		Method: req.Method, URL: req.URL, Token: req.Token, Now: now,
		Algorithms: []string{dpop.AlgES384, dpop.AlgES256},
	})
	require.NoError(t, err)
	assert.Equal(t, dpop.AlgES256, verified.Algorithm)
	want, err := dpop.Thumbprint(k.Public().(*ecdsa.PublicKey))
	require.NoError(t, err)
	assert.Equal(t, want, verified.Thumbprint)

	digest := sha256.Sum256([]byte("m"))
	sig, err := k.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	assert.True(t, ecdsa.VerifyASN1(k.Public().(*ecdsa.PublicKey), digest[:], sig))
	double := sha256.Sum256(digest[:])
	assert.False(t, ecdsa.VerifyASN1(k.Public().(*ecdsa.PublicKey), double[:], sig), "digest must not be hashed a second time")
}

func TestEnclaveUserKey_SignRefusesOtherHashesAndLengths(t *testing.T) {
	k := softwareEnclaveUserKey(t)
	d384 := sha512.Sum384([]byte("m"))
	_, err := k.Sign(rand.Reader, d384[:], crypto.SHA384)
	assert.Error(t, err, "SHA-384")
	_, err = k.Sign(rand.Reader, d384[:32], crypto.SHA384)
	assert.Error(t, err, "SHA-384 option with a 32-byte digest")
	_, err = k.Sign(rand.Reader, make([]byte, 31), crypto.SHA256)
	assert.Error(t, err, "31-byte digest")
	_, err = k.Sign(rand.Reader, make([]byte, 32), nil)
	assert.Error(t, err, "no hash option")
}
