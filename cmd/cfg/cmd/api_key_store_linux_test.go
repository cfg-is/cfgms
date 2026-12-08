// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux

package cmd

import (
	"testing"

	"github.com/cfgis/cfgms/pkg/testutil/secretservice"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests in this file run `cfg api-key create --store-credential` against the
// real oskeychain provider (apiKeyStoreFn is not replaced). The host's Secret
// Service is replaced by the pkg/testutil/secretservice fixture, so every host
// takes the same code path.

func TestAPIKeyCreateStoreCredential_RealProvider_Stores(t *testing.T) {
	secret := newTestAPIKeySecret(t)
	svc := secretservice.Start(t)
	h := newAPIKeyHarness(t, createdHandler(secret))

	out, err := h.run(storeCreateArgs("nightly-report")...)
	require.NoError(t, err)

	got, ok := svc.Item(apiKeyStoreItemPrefix + "nightly-report")
	require.True(t, ok, "the key is written to the Secret Service")
	assert.Equal(t, secret, got)
	assert.Equal(t, "key-1 "+apiKeyTestExpires+"\n", out.stdout)
	assert.NotContains(t, out.all(), secret)
	assert.Equal(t, 1, h.reqs.count("POST"))

	log := svc.ArgvLog()
	require.NotEmpty(t, log, "the real provider ran secret-tool")
	for _, line := range log {
		assert.NotContains(t, line, secret, "the secret never appears in secret-tool arguments")
	}
}

func TestAPIKeyCreateStoreCredential_RealProvider_RefusesBeforeAnyRequest(t *testing.T) {
	const target = "nightly-report"
	item := apiKeyStoreItemPrefix + target

	t.Run("collection locked", func(t *testing.T) {
		secret := newTestAPIKeySecret(t)
		svc := secretservice.Start(t)
		svc.SetLocked(true)
		h := newAPIKeyHarness(t, createdHandler(secret))

		out, err := h.run(storeCreateArgs(target)...)
		assertStoreFailure(t, secret, out, err)
		assert.Contains(t, err.Error(), "none is available")
		assert.Contains(t, err.Error(), "no API key was created")
		assert.Empty(t, h.reqs.all())
		_, ok := svc.Item(item)
		assert.False(t, ok)
		assert.Empty(t, svc.ArgvLog(), "a locked collection is never asked")
	})

	t.Run("no secret-tool on PATH", func(t *testing.T) {
		secret := newTestAPIKeySecret(t)
		secretservice.Start(t)
		t.Setenv("PATH", t.TempDir())
		h := newAPIKeyHarness(t, createdHandler(secret))

		out, err := h.run(storeCreateArgs(target)...)
		assertStoreFailure(t, secret, out, err)
		assert.Contains(t, err.Error(), "none is available")
		assert.Empty(t, h.reqs.all())
	})

	t.Run("no session bus", func(t *testing.T) {
		secret := newTestAPIKeySecret(t)
		secretservice.Start(t)
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
		h := newAPIKeyHarness(t, createdHandler(secret))

		out, err := h.run(storeCreateArgs(target)...)
		assertStoreFailure(t, secret, out, err)
		assert.Contains(t, err.Error(), "none is available")
		assert.Empty(t, h.reqs.all())
	})

	t.Run("item exists", func(t *testing.T) {
		secret := newTestAPIKeySecret(t)
		svc := secretservice.Start(t)
		svc.PutItem(item, "pre-existing")
		h := newAPIKeyHarness(t, createdHandler(secret))

		out, err := h.run(storeCreateArgs(target)...)
		assertStoreFailure(t, secret, out, err)
		assert.Contains(t, err.Error(), "already holds "+item)
		assert.Empty(t, h.reqs.all())
		got, ok := svc.Item(item)
		require.True(t, ok)
		assert.Equal(t, "pre-existing", got)
	})

	t.Run("item in a locked collection", func(t *testing.T) {
		secret := newTestAPIKeySecret(t)
		svc := secretservice.Start(t)
		svc.PutLockedItem(item, "pre-existing")
		h := newAPIKeyHarness(t, createdHandler(secret))

		out, err := h.run(storeCreateArgs(target)...)
		assertStoreFailure(t, secret, out, err)
		assert.Contains(t, err.Error(), "could not be read for "+item)
		assert.Contains(t, err.Error(), "locked collection")
		assert.Empty(t, h.reqs.all(), "a silent lookup miss is not an absent item")
		assert.Equal(t, 1, svc.SearchCalls())
		_, ok := svc.Item(item)
		assert.False(t, ok, "nothing is written over the locked item")
	})

	t.Run("lookup fails", func(t *testing.T) {
		secret := newTestAPIKeySecret(t)
		svc := secretservice.Start(t)
		svc.FailLookups()
		h := newAPIKeyHarness(t, createdHandler(secret))

		out, err := h.run(storeCreateArgs(target)...)
		assertStoreFailure(t, secret, out, err)
		assert.Contains(t, err.Error(), "could not be read for "+item)
		assert.Contains(t, err.Error(), "locked object")
		assert.Empty(t, h.reqs.all(), "a failed lookup is not read as an absent item")
		_, ok := svc.Item(item)
		assert.False(t, ok)
	})
}
