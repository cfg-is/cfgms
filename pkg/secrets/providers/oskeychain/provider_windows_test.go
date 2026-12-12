// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package oskeychain

import (
	"context"
	"testing"
	"unsafe"

	"github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// These tests run against the live Credential Manager of the logon session the
// test process runs in. A test cannot log off, so each one reads back the
// persistence level Windows recorded for the item: CRED_PERSIST_LOCAL_MACHINE is
// the level that keeps an item for later logon sessions of the same user on the
// same machine, CRED_PERSIST_SESSION the level that drops it at logoff.

// credPersistOf returns the CRED_PERSIST_* level the Credential Manager reports
// for the generic credential stored under key. It reads the item with CredReadW
// rather than through the backend, so it sees what Windows stored, not what the
// backend meant to write.
func credPersistOf(t *testing.T, key string) uint32 {
	t.Helper()
	target, err := windows.UTF16PtrFromString(key)
	require.NoError(t, err)

	var pcred *credentialW
	ret, _, callErr := procCredReadW.Call(
		uintptr(unsafe.Pointer(target)),
		uintptr(credTypeGeneric),
		0, // flags
		uintptr(unsafe.Pointer(&pcred)),
	)
	require.NotZerof(t, ret, "CredReadW(%q) failed: %v", key, callErr)
	require.NotNil(t, pcred, "CredReadW(%q) returned no credential", key)
	defer func() { _, _, _ = procCredFreeProc.Call(uintptr(unsafe.Pointer(pcred))) }()

	return pcred.Persist
}

// openStore opens a store through the provider, the way a caller does, and fails
// the test when the Credential Manager store cannot be opened.
func openStore(t *testing.T, config map[string]interface{}) interfaces.SecretStore {
	t.Helper()
	store, err := (&Provider{}).CreateSecretStore(config)
	require.NoError(t, err)
	require.NotNil(t, store)
	return store
}

// storeItem writes a fresh item through store and registers its removal. It
// returns the item's key.
func storeItem(t *testing.T, store interfaces.SecretStore, label string) string {
	t.Helper()
	ctx := context.Background()
	key := "cfgms/test/" + label + "-" + randHex(t, 6)
	t.Cleanup(func() { _ = store.DeleteSecret(ctx, key) })
	require.NoError(t, store.StoreSecret(ctx, &interfaces.SecretRequest{Key: key, Value: "val-" + randHex(t, 16)}))
	return key
}

// TestWindowsNativeOnlyStorePersistsLocalMachine is the [REQUIRED TEST] for the
// ConfigNativeOnly contract on Windows: an item written through a native-only
// store is recorded with CRED_PERSIST_LOCAL_MACHINE, so it outlives the logon
// session.
func TestWindowsNativeOnlyStorePersistsLocalMachine(t *testing.T) {
	store := openStore(t, map[string]interface{}{ConfigNativeOnly: true})
	key := storeItem(t, store, "native-only")

	assert.Equal(t, uint32(2), credPersistOf(t, key),
		"a native-only store must write with CRED_PERSIST_LOCAL_MACHINE (2)")

	// The persistent item is an ordinary item for the rest of the store contract.
	ctx := context.Background()
	got, err := store.GetSecret(ctx, key)
	require.NoError(t, err)
	assert.NotEmpty(t, got.Value)
	require.NoError(t, store.DeleteSecret(ctx, key))
	_, err = store.GetSecret(ctx, key)
	assert.ErrorIs(t, err, interfaces.ErrSecretNotFound)
}

// TestWindowsSessionStorePersistsSession is the [REQUIRED TEST] that a store
// which is not native-only keeps the session level: with ConfigNativeOnly false
// and with the key absent, an item is recorded with CRED_PERSIST_SESSION.
func TestWindowsSessionStorePersistsSession(t *testing.T) {
	configs := map[string]map[string]interface{}{
		"native_only false":  {ConfigNativeOnly: false},
		"native_only absent": {},
		"nil config":         nil,
	}
	for name, config := range configs {
		t.Run(name, func(t *testing.T) {
			store := openStore(t, config)
			key := storeItem(t, store, "session")

			assert.Equal(t, uint32(1), credPersistOf(t, key),
				"a store that is not native-only must write with CRED_PERSIST_SESSION (1)")
		})
	}
}

// TestWindowsNativeOnlyStoreReplacesSessionItem covers a name that already holds
// a session-scoped item: after a native-only store writes it, the item is
// persistent. A leftover session level would lose the new value at logoff.
func TestWindowsNativeOnlyStoreReplacesSessionItem(t *testing.T) {
	session := openStore(t, nil)
	key := storeItem(t, session, "replace")
	require.Equal(t, uint32(1), credPersistOf(t, key), "precondition: the item starts session-scoped")

	ctx := context.Background()
	native := openStore(t, map[string]interface{}{ConfigNativeOnly: true})
	value := "val-" + randHex(t, 16)
	require.NoError(t, native.StoreSecret(ctx, &interfaces.SecretRequest{Key: key, Value: value}))

	assert.Equal(t, uint32(2), credPersistOf(t, key),
		"a native-only write over a session item must leave the item at CRED_PERSIST_LOCAL_MACHINE (2)")
	got, err := native.GetSecret(ctx, key)
	require.NoError(t, err)
	assert.Equal(t, value, got.Value)
}

// TestWindowsNativeOnlyCompareAndSwapPersistsLocalMachine covers the second
// write path of a store: CompareAndSwapSecret writes the value and a companion
// version entry. Both must persist, or after a logoff the value would be there
// with its version gone and the next swap would read version 0.
func TestWindowsNativeOnlyCompareAndSwapPersistsLocalMachine(t *testing.T) {
	store := openStore(t, map[string]interface{}{ConfigNativeOnly: true})
	ctx := context.Background()
	key := "cfgms/test/cas-" + randHex(t, 6)
	versionKey := key + casVersionKeySuffix
	// DeleteSecret(key) removes the version companion as well; a version key
	// itself is refused as a caller key.
	t.Cleanup(func() { _ = store.DeleteSecret(ctx, key) })

	version, swapped, err := store.CompareAndSwapSecret(ctx, key, 0,
		&interfaces.SecretRequest{Key: key, Value: "val-" + randHex(t, 16)})
	require.NoError(t, err)
	require.True(t, swapped)
	require.Equal(t, 1, version)

	assert.Equal(t, uint32(2), credPersistOf(t, key), "the value must persist")
	assert.Equal(t, uint32(2), credPersistOf(t, versionKey), "the version companion must persist")
}

// TestWindowsBackendRefusesUnsetPersistLevel covers a backend that was built
// without a persistence level: set must refuse the write before it reaches the
// Credential Manager, so no item can be stored at a level nobody chose.
func TestWindowsBackendRefusesUnsetPersistLevel(t *testing.T) {
	unset := &credManBackend{}
	key := "cfgms/test/unset-" + randHex(t, 6)
	t.Cleanup(func() { _ = unset.del(key) })

	err := unset.set(key, []byte("val-"+randHex(t, 16)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "persistence level 0")

	_, err = unset.get(key)
	assert.ErrorIs(t, err, errSecretNotFound, "a refused write must leave no item")
}
