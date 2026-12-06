// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// overrideNoSessionStore makes the host look like one with no OS keychain.
func overrideNoSessionStore(t *testing.T) {
	t.Helper()
	orig := sessionStoreFn
	sessionStoreFn = func() (interfaces.SecretStore, error) { return nil, nil }
	t.Cleanup(func() { sessionStoreFn = orig })
}

// signAndVerify makes a proof with k and verifies it with the production verifier.
func signAndVerify(t *testing.T, k *deviceKey) {
	t.Helper()
	now := time.Now()
	proof, err := dpop.Sign(k.signer, dpop.Request{Method: "GET", URL: "https://c.example.test/x", Token: "tok", Time: now})
	require.NoError(t, err)
	verified, err := dpop.Verify(proof, dpop.Expect{
		Method: "GET", URL: "https://c.example.test/x", Token: "tok", Now: now,
		Algorithms: []string{dpop.AlgES384, dpop.AlgES256},
	})
	require.NoError(t, err)
	assert.True(t, verified.Thumbprint == k.thumbprint)
}

func TestDeviceKey_NewForEachAlgorithm(t *testing.T) {
	for _, alg := range []string{dpop.AlgES384, dpop.AlgES256} {
		k, err := newDeviceKey(alg)
		require.NoError(t, err)
		assert.Equal(t, alg, k.algorithm)
		assert.Len(t, k.thumbprint, 43)
		pub, ok := k.signer.Public().(*ecdsa.PublicKey)
		require.True(t, ok)
		want, err := dpop.Thumbprint(pub)
		require.NoError(t, err)
		assert.True(t, k.thumbprint == want)
		signAndVerify(t, k)
	}
	k, err := newDeviceKey("RS256")
	assert.Error(t, err)
	assert.Nil(t, k)
}

func TestDeviceKey_StoreAndLoad(t *testing.T) {
	overrideSessionStore(t, newTestSessionStore())
	k := newTestDeviceKey(t)
	require.NoError(t, storeDeviceKey(k))
	loaded, err := loadDeviceKey(k.thumbprint, k.algorithm)
	require.NoError(t, err)
	assert.True(t, loaded.thumbprint == k.thumbprint)
	signAndVerify(t, loaded)
}

func TestDeviceKey_NoStore(t *testing.T) {
	overrideNoSessionStore(t)
	k := newTestDeviceKey(t)
	assert.ErrorIs(t, storeDeviceKey(k), errSessionStoreUnavailable)
	_, err := loadDeviceKey(k.thumbprint, k.algorithm)
	assert.ErrorIs(t, err, errDeviceKeyUnusable)
}

func TestDeviceKey_LoadRefusesAnythingButTheNamedKey(t *testing.T) {
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	k := newTestDeviceKey(t)
	other := newTestDeviceKey(t)
	es256, err := newDeviceKey(dpop.AlgES256)
	require.NoError(t, err)
	put := func(thumbprint, value string) {
		require.NoError(t, store.StoreSecret(context.Background(), &interfaces.SecretRequest{Key: deviceKeyItem(thumbprint), Value: value}))
	}
	notPKCS8 := base64.StdEncoding.EncodeToString([]byte("not a key"))

	put("not-base64-thumb", "!!!not base64!!!")
	put("not-pkcs8-thumb", notPKCS8)
	put(k.thumbprint, base64.StdEncoding.EncodeToString(other.pkcs8)) // another key under this name
	require.NoError(t, storeDeviceKey(es256))

	cases := map[string]struct{ thumbprint, algorithm string }{
		"missing item":         {"no-such-thumbprint", dpop.AlgES384},
		"not base64":           {"not-base64-thumb", dpop.AlgES384},
		"not PKCS#8":           {"not-pkcs8-thumb", dpop.AlgES384},
		"another key":          {k.thumbprint, k.algorithm},
		"other algorithm name": {es256.thumbprint, dpop.AlgES384},
		"empty thumbprint":     {"", dpop.AlgES384},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := loadDeviceKey(tc.thumbprint, tc.algorithm)
			assert.Nil(t, got)
			assert.ErrorIs(t, err, errDeviceKeyUnusable)
		})
	}
}

func sizedRecord() *sessionRecord {
	return &sessionRecord{
		Token: strings.Repeat("t", 64), SessionID: strings.Repeat("s", 36), ControllerURL: "https://controller.example.test:8443",
		ConnectionName: "name", AbsoluteExpiry: time.Now().Add(time.Hour), CACertPEM: strings.Repeat("c", 2000),
		ClockOffsetMS: -600000,
	}
}

func TestStoreBoundSession_StoresRecordAndKeyApart(t *testing.T) {
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	k := newTestDeviceKey(t)
	rec := sizedRecord()
	require.NoError(t, storeBoundSession("rec-key", rec, k))

	assert.Len(t, store.secrets, 2)
	assert.Contains(t, store.secrets, "rec-key")
	assert.Contains(t, store.secrets, deviceKeyItem(k.thumbprint))

	raw := store.secrets["rec-key"]
	var decoded map[string]any
	require.NoError(t, json.Unmarshal([]byte(raw), &decoded))
	assert.True(t, decoded["key_thumbprint"] == k.thumbprint)
	assert.True(t, decoded["key_algorithm"] == k.algorithm)
	assert.False(t, strings.Contains(raw, base64.StdEncoding.EncodeToString(k.pkcs8)), "the record holds the private key")

	loaded, err := loadSessionRecord("rec-key")
	require.NoError(t, err)
	got, err := sessionDeviceKey(loaded)
	require.NoError(t, err)
	assert.True(t, got.thumbprint == k.thumbprint)
}

func TestStoreBoundSession_NoStore(t *testing.T) {
	overrideNoSessionStore(t)
	assert.ErrorIs(t, storeBoundSession("rec-key", sizedRecord(), newTestDeviceKey(t)), errSessionStoreUnavailable)
}

// recordWriteFails is the real test store with the write of one key failing.
type recordWriteFails struct {
	*testSessionStore
	key string
}

func (s recordWriteFails) StoreSecret(ctx context.Context, req *interfaces.SecretRequest) error {
	if req.Key == s.key {
		return errors.New("keychain write refused")
	}
	return s.testSessionStore.StoreSecret(ctx, req)
}

func TestStoreBoundSession_RecordWriteFailureRemovesTheKey(t *testing.T) {
	inner := newTestSessionStore()
	overrideSessionStore(t, recordWriteFails{testSessionStore: inner, key: "rec-key"})
	k := newTestDeviceKey(t)
	assert.Error(t, storeBoundSession("rec-key", sizedRecord(), k))
	assert.Empty(t, inner.secrets)
}

func TestStoreBoundSession_ReplacingASessionRemovesItsKey(t *testing.T) {
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	first, second := newTestDeviceKey(t), newTestDeviceKey(t)
	require.NoError(t, storeBoundSession("rec-key", sizedRecord(), first))
	require.NoError(t, storeBoundSession("rec-key", sizedRecord(), second))
	assert.Len(t, store.secrets, 2)
	assert.NotContains(t, store.secrets, deviceKeyItem(first.thumbprint))
	assert.Contains(t, store.secrets, deviceKeyItem(second.thumbprint))

	// The same key again keeps its item.
	require.NoError(t, storeBoundSession("rec-key", sizedRecord(), second))
	assert.Contains(t, store.secrets, deviceKeyItem(second.thumbprint))
}

func TestDeleteBoundSession_RemovesBothAndIsIdempotent(t *testing.T) {
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	k := newTestDeviceKey(t)
	require.NoError(t, storeBoundSession("rec-key", sizedRecord(), k))
	require.NoError(t, deleteBoundSession("rec-key"))
	assert.Empty(t, store.secrets)
	assert.NoError(t, deleteBoundSession("rec-key"))
}

func TestStoreBoundSession_ItemsFitTheKeychainValueLimit(t *testing.T) {
	const keychainLimit = 2560
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	k := newTestDeviceKey(t)
	require.Equal(t, dpop.AlgES384, k.algorithm)
	require.NoError(t, storeBoundSession("rec-key", sizedRecord(), k))
	assert.Less(t, len(store.secrets["rec-key"]), keychainLimit)
	assert.Less(t, len(store.secrets[deviceKeyItem(k.thumbprint)]), keychainLimit)
	assert.Less(t, len(store.secrets[deviceKeyItem(k.thumbprint)]), 400)
}

func TestStoreBoundSession_WritesNoFile(t *testing.T) {
	dir := t.TempDir()
	orig := userConfigDirFn
	userConfigDirFn = func() (string, error) { return dir, nil }
	t.Cleanup(func() { userConfigDirFn = orig })
	overrideSessionStore(t, newTestSessionStore())

	k := newTestDeviceKey(t)
	require.NoError(t, storeBoundSession("rec-key", sizedRecord(), k))
	loaded, err := loadSessionRecord("rec-key")
	require.NoError(t, err)
	_, err = sessionDeviceKey(loaded)
	require.NoError(t, err)
	require.NoError(t, deleteBoundSession("rec-key"))

	var files []string
	require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, path)
		}
		return err
	}))
	assert.Empty(t, files)
}

func TestWithNewDeviceKey(t *testing.T) {
	refusal := func(algs ...string) error { return &proofRefusedError{algorithms: algs} }
	otherErr := errors.New("connection reset")

	t.Run("first try", func(t *testing.T) {
		var used []string
		key, err := withNewDeviceKey(func(k *deviceKey) error { used = append(used, k.algorithm); return nil })
		require.NoError(t, err)
		assert.Equal(t, dpop.AlgES384, key.algorithm)
		assert.Len(t, used, 1)
	})
	t.Run("controller retired the stronger algorithm", func(t *testing.T) {
		var used []string
		key, err := withNewDeviceKey(func(k *deviceKey) error {
			used = append(used, k.algorithm)
			if k.algorithm == dpop.AlgES384 {
				return refusal(dpop.AlgES256)
			}
			return nil
		})
		require.NoError(t, err)
		assert.Equal(t, dpop.AlgES256, key.algorithm)
		assert.Equal(t, []string{dpop.AlgES384, dpop.AlgES256}, used)
	})
	failing := map[string]error{
		"refusal that still names the tried algorithm": refusal(dpop.AlgES384, dpop.AlgES256),
		"refusal with no algorithms":                   refusal(),
		"another error":                                otherErr,
	}
	for name, failure := range failing {
		t.Run(name, func(t *testing.T) {
			calls := 0
			key, err := withNewDeviceKey(func(*deviceKey) error { calls++; return failure })
			assert.Nil(t, key)
			assert.Equal(t, failure, err)
			assert.Equal(t, 1, calls)
		})
	}
	t.Run("refused for both", func(t *testing.T) {
		calls := 0
		last := refusal("ES512")
		key, err := withNewDeviceKey(func(k *deviceKey) error {
			calls++
			if k.algorithm == dpop.AlgES384 {
				return refusal(dpop.AlgES256)
			}
			return last
		})
		assert.Nil(t, key)
		assert.Equal(t, last, err)
		assert.Equal(t, 2, calls)
	})
}

// useDeviceKeyChips installs chip sources for one test.
func useDeviceKeyChips(t *testing.T, sources ...chipKeySource) {
	t.Helper()
	orig := deviceKeyChips
	deviceKeyChips = sources
	t.Cleanup(func() { deviceKeyChips = orig })
}

// softChip is a chip source for the selection tests, which must run on every platform.
// It is a decorator around real crypto, not a mock of a CFGMS component: its keys are
// real ECDSA keys, and it only answers "no chip" or "not this algorithm" the way a host
// without a chip or with a P-256-only chip does. The TPM source itself is tested
// against the TPM simulator (device_key_tpm_sim_linux_test.go).
type softChip struct {
	name       string
	algorithms []string // the algorithms the chip does; empty with noChip unset means none
	noChip     bool
	makeErr    error // a failure of the chip when making a key
	keys       map[string]*ecdsa.PrivateKey
	deleted    int
}

func (c *softChip) kind() string { return c.name }

func (c *softChip) make(algorithm string) (crypto.Signer, json.RawMessage, error) {
	if c.noChip {
		return nil, nil, errNoChip
	}
	if c.makeErr != nil {
		return nil, nil, c.makeErr
	}
	if !containsString(c.algorithms, algorithm) {
		return nil, nil, errChipAlgorithm
	}
	k, err := newDeviceKey(algorithm)
	if err != nil {
		return nil, nil, err
	}
	if c.keys == nil {
		c.keys = map[string]*ecdsa.PrivateKey{}
	}
	priv := k.signer.(*ecdsa.PrivateKey)
	c.keys[k.thumbprint] = priv
	ref, _ := json.Marshal(map[string]string{"id": k.thumbprint})
	return priv, ref, nil
}

func (c *softChip) open(ref json.RawMessage) (crypto.Signer, error) {
	var r struct{ ID string }
	if err := json.Unmarshal(ref, &r); err != nil || c.keys[r.ID] == nil {
		return nil, errors.New("no such key")
	}
	return c.keys[r.ID], nil
}

func (c *softChip) delete(json.RawMessage) error { c.deleted++; return nil }

func TestWithNewDeviceKey_ChipSelection(t *testing.T) {
	es256, es384 := dpop.AlgES256, dpop.AlgES384
	refusal := func(algs ...string) error { return &proofRefusedError{algorithms: algs} }
	other := errors.New("connection reset")
	// accept decides each sign-in from the key it is given.
	acceptOnly := func(list ...string) func(*deviceKey) error {
		return func(k *deviceKey) error {
			if containsString(list, k.algorithm) {
				return nil
			}
			return refusal(list...)
		}
	}
	cases := []struct {
		name      string
		chip      *softChip
		signIn    func(*deviceKey) error
		wantKind  string
		wantAlg   string
		wantCalls int
		wantErr   error
	}{
		{"no chip", &softChip{name: "tpm", noChip: true}, acceptOnly(es384, es256), deviceKeyKindSoftware, es384, 1, nil},
		{"chip with both", &softChip{name: "tpm", algorithms: []string{es384, es256}}, acceptOnly(es384, es256), "tpm", es384, 1, nil},
		{"chip P-256 only beats a software P-384 key", &softChip{name: "tpm", algorithms: []string{es256}}, acceptOnly(es384, es256), "tpm", es256, 1, nil},
		{"controller accepts ES256 only", &softChip{name: "tpm", algorithms: []string{es384, es256}}, acceptOnly(es256), "tpm", es256, 2, nil},
		{"controller accepts ES384 only, chip P-256 only", &softChip{name: "tpm", algorithms: []string{es256}}, acceptOnly(es384), deviceKeyKindSoftware, es384, 2, nil},
		{"controller accepts ES256 only, no chip", &softChip{name: "tpm", noChip: true}, acceptOnly(es256), deviceKeyKindSoftware, es256, 2, nil},
		{"empty list ends the sign-in", &softChip{name: "tpm", algorithms: []string{es384, es256}}, func(*deviceKey) error { return refusal() }, "", "", 1, refusal()},
		{"another error is returned at once", &softChip{name: "tpm", algorithms: []string{es384, es256}}, func(*deviceKey) error { return other }, "", "", 1, other},
		{"chip failure falls through to software", &softChip{name: "tpm", makeErr: errors.New("TPM busy")}, acceptOnly(es384, es256), deviceKeyKindSoftware, es384, 1, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useDeviceKeyChips(t, tc.chip)
			calls := 0
			key, err := withNewDeviceKey(func(k *deviceKey) error { calls++; return tc.signIn(k) })
			assert.Equal(t, tc.wantCalls, calls)
			if tc.wantErr != nil {
				assert.Nil(t, key)
				assert.Equal(t, tc.wantErr, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantKind, key.kind)
			assert.Equal(t, tc.wantAlg, key.algorithm)
			signAndVerify(t, key)
		})
	}
}

func TestWithNewDeviceKey_UnusedChipKeysAreReleased(t *testing.T) {
	chip := &softChip{name: "tpm", algorithms: []string{dpop.AlgES384, dpop.AlgES256}}
	useDeviceKeyChips(t, chip)
	key, err := withNewDeviceKey(func(k *deviceKey) error {
		if k.algorithm == dpop.AlgES384 {
			return &proofRefusedError{algorithms: []string{dpop.AlgES256}}
		}
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, 1, chip.deleted, "the refused chip key is released, the used one is not")
	assert.Equal(t, dpop.AlgES256, key.algorithm)
}

func TestDeviceKey_ChipKeyStoreLoadDelete(t *testing.T) {
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	chip := &softChip{name: "tpm", algorithms: []string{dpop.AlgES384}}
	useDeviceKeyChips(t, chip)
	k, err := makeChipKey(chip, dpop.AlgES384)
	require.NoError(t, err)
	require.NoError(t, storeDeviceKey(k))
	item := store.secrets[deviceKeyItem(k.thumbprint)]
	assert.True(t, strings.HasPrefix(item, `{"kind":"tpm"`), item)
	assert.Less(t, len(item), 2560)

	loaded, err := loadDeviceKey(k.thumbprint, k.algorithm)
	require.NoError(t, err)
	assert.Equal(t, "tpm", loaded.kind)
	signAndVerify(t, loaded)

	require.NoError(t, deleteDeviceKey(k.thumbprint))
	assert.Equal(t, 1, chip.deleted, "the chip is told to release the key")
	assert.Empty(t, store.secrets)
}

func TestDeviceKey_ItemFormats(t *testing.T) {
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	k := newTestDeviceKey(t)
	put := func(thumbprint, value string) {
		require.NoError(t, store.StoreSecret(context.Background(), &interfaces.SecretRequest{Key: deviceKeyItem(thumbprint), Value: value}))
	}

	// A software item is what the code before chip keys wrote: bare base64 PKCS#8.
	require.NoError(t, storeDeviceKey(k))
	assert.Equal(t, base64.StdEncoding.EncodeToString(k.pkcs8), store.secrets[deviceKeyItem(k.thumbprint)])
	delete(store.secrets, deviceKeyItem(k.thumbprint))
	put(k.thumbprint, base64.StdEncoding.EncodeToString(k.pkcs8))
	loaded, err := loadDeviceKey(k.thumbprint, k.algorithm)
	require.NoError(t, err)
	assert.Equal(t, deviceKeyKindSoftware, loaded.kind)
	signAndVerify(t, loaded)

	useDeviceKeyChips(t, &softChip{name: "tpm"})
	for name, value := range map[string]string{
		"unknown kind":     `{"kind":"vault","ref":{"id":"x"}}`,
		"broken JSON":      `{"kind":"tpm","ref":`,
		"no kind":          `{"ref":{"id":"x"}}`,
		"no ref":           `{"kind":"tpm"}`,
		"reference absent": `{"kind":"tpm","ref":{"id":"nothing"}}`,
		"not an object":    `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			put("chip-thumb", value)
			got, err := loadDeviceKey("chip-thumb", dpop.AlgES384)
			assert.Nil(t, got)
			assert.ErrorIs(t, err, errDeviceKeyUnusable)
		})
	}
}

// otherKeySigner presents one key's public key and signs with another.
type otherKeySigner struct {
	pub    crypto.PublicKey
	signer crypto.Signer
}

func (s otherKeySigner) Public() crypto.PublicKey { return s.pub }
func (s otherKeySigner) Sign(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	return s.signer.Sign(r, d, o)
}

// failingSigner presents a real public key and cannot sign.
type failingSigner struct{ pub crypto.PublicKey }

func (s failingSigner) Public() crypto.PublicKey { return s.pub }
func (failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("the key cannot sign")
}

func TestProbeDeviceSigner(t *testing.T) {
	for _, alg := range []string{dpop.AlgES384, dpop.AlgES256} {
		t.Run(alg, func(t *testing.T) {
			k, err := newDeviceKey(alg)
			require.NoError(t, err)
			assert.NoError(t, probeDeviceSigner(k.signer), "a real key passes")

			other, err := newDeviceKey(alg)
			require.NoError(t, err)
			assert.Error(t, probeDeviceSigner(otherKeySigner{pub: k.signer.Public(), signer: other.signer}),
				"a signature made with another key fails")
			assert.Error(t, probeDeviceSigner(failingSigner{pub: k.signer.Public()}), "a signer that errors fails")
		})
	}
}

// TestDefaultDeviceKeyChips_ContainTPM proves the production chip sources, which
// TestMain keeps out of the live list, contain the TPM source on every OS, once.
func TestDefaultDeviceKeyChips_ContainTPM(t *testing.T) {
	tpm := 0
	for _, src := range defaultDeviceKeyChips() {
		if src.kind() == deviceKeyKindTPM {
			tpm++
		}
	}
	assert.Equal(t, 1, tpm)
	assert.Empty(t, deviceKeyChips, "TestMain clears the live list: no test reaches a real chip by default")
}
