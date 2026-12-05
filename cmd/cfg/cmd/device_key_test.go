// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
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
