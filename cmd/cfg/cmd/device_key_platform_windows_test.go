// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/registration/identity"
	"github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/session/dpop"
)

func TestPlatformChipSource_RegisteredBeforeTPM(t *testing.T) {
	var kinds []string
	for _, src := range defaultDeviceKeyChips() {
		kinds = append(kinds, src.kind())
	}
	assert.Equal(t, []string{deviceKeyKindPlatform, deviceKeyKindTPM}, kinds)
	assert.Equal(t, "platform", deviceKeyKindPlatform, "the kind is stored in keychain items")
}

// TestPlatformChipSource_NoKeychainIsNoChip proves a host with no OS keychain never
// gets a persistent platform key: make answers errNoChip before any CNG call.
func TestPlatformChipSource_NoKeychainIsNoChip(t *testing.T) {
	overrideNoSessionStore(t)
	for _, alg := range []string{dpop.AlgES384, dpop.AlgES256} {
		signer, ref, err := platformChipSource{}.make(alg)
		assert.ErrorIs(t, err, errNoChip)
		assert.Nil(t, signer)
		assert.Nil(t, ref)
	}
}

// TestPlatformChipSource_SelectionOnThisHost runs the selection end to end with a
// keychain, on whatever this host has (no TPM, a TPM the platform key store or the
// raw TPM source can use): the sign-in gets a key of a known kind that signs a proof
// the production verifier accepts. A platform key made is deleted again.
func TestPlatformChipSource_SelectionOnThisHost(t *testing.T) {
	overrideSessionStore(t, newTestSessionStore())
	useDeviceKeyChips(t, platformChipSource{}, tpmChipSource{})
	key, err := withNewDeviceKey(func(*deviceKey) error { return nil })
	require.NoError(t, err)
	t.Cleanup(func() { releaseDeviceKey(key) })
	t.Logf("selected kind %q, algorithm %s", key.kind, key.algorithm)
	assert.Contains(t, []string{deviceKeyKindSoftware, deviceKeyKindTPM, deviceKeyKindPlatform}, key.kind)
	signAndVerify(t, key)
}

// platformItem writes a hand-made platform key item for thumbprint into store.
func platformItem(t *testing.T, store interfaces.SecretStore, thumbprint string, ref any) {
	t.Helper()
	raw, err := json.Marshal(ref)
	require.NoError(t, err)
	value, err := json.Marshal(chipKeyItem{Kind: deviceKeyKindPlatform, Ref: raw})
	require.NoError(t, err)
	require.NoError(t, store.StoreSecret(context.Background(), &interfaces.SecretRequest{
		Key: deviceKeyItem(thumbprint), Value: string(value),
	}))
}

// TestPlatformChipSource_OpenRefusesBadReferences proves a stored reference to another
// provider (including the Software Key Storage Provider) or a name cfg never makes is
// refused, so the session is not used.
func TestPlatformChipSource_OpenRefusesBadReferences(t *testing.T) {
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	useDeviceKeyChips(t, platformChipSource{})
	goodName := "cfgms-user-key-" + strings.Repeat("ab", 16)
	refs := map[string]any{
		"unknown provider":  platformKeyRef{Provider: "Microsoft Smart Card Key Storage Provider", Name: goodName},
		"software provider": platformKeyRef{Provider: "Microsoft Software Key Storage Provider", Name: goodName},
		"malformed name":    platformKeyRef{Provider: identity.PlatformCryptoProvider, Name: `cfgms-user-key-..\x`},
		"device key name":   platformKeyRef{Provider: identity.PlatformCryptoProvider, Name: "cfgms-steward-device-identity-00"},
		"empty name":        platformKeyRef{Provider: identity.PlatformCryptoProvider},
		"not an object":     "provider",
	}
	for name, ref := range refs {
		t.Run(name, func(t *testing.T) {
			thumbprint := "thumb-" + strings.ReplaceAll(name, " ", "-")
			platformItem(t, store, thumbprint, ref)
			_, err := loadDeviceKey(thumbprint, dpop.AlgES384)
			assert.True(t, errors.Is(err, errDeviceKeyUnusable), "got %v", err)

			raw, mErr := json.Marshal(ref)
			require.NoError(t, mErr)
			_, err = platformChipSource{}.open(raw)
			assert.Error(t, err)
			assert.Error(t, platformChipSource{}.delete(raw), "delete refuses the reference too")
		})
	}
}

func TestPlatformKeyError(t *testing.T) {
	assert.ErrorIs(t, platformKeyError(identity.ErrUserKeyUnavailable), errNoChip)
	assert.ErrorIs(t, platformKeyError(identity.ErrUserKeyUnsupported), errNoChip)
	assert.ErrorIs(t, platformKeyError(identity.ErrUserKeyCurveUnsupported), errChipAlgorithm)
	other := errors.New("TPM busy")
	err := platformKeyError(other)
	assert.ErrorIs(t, err, other)
	assert.False(t, errors.Is(err, errNoChip) || errors.Is(err, errChipAlgorithm))
}
