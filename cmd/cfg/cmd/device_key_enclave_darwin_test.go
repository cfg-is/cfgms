// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build darwin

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

// countEnclaveCreates makes enclaveCreate count its calls (it still calls the real
// Secure Enclave code) for the rest of the test.
func countEnclaveCreates(t *testing.T) *int {
	t.Helper()
	orig := enclaveCreate
	calls := 0
	enclaveCreate = func() (*identity.EnclaveUserKey, error) {
		calls++
		return orig()
	}
	t.Cleanup(func() { enclaveCreate = orig })
	return &calls
}

func TestEnclaveChip_KindIsStable(t *testing.T) {
	assert.Equal(t, "enclave", enclaveChipSource{}.kind())
	useDeviceKeyChips(t, tpmChipSource{}, enclaveChipSource{})
	assert.Equal(t, enclaveChipSource{}, chipSourceFor("enclave"))
}

func TestEnclaveChip_ES384IsNotInTheEnclave(t *testing.T) {
	overrideSessionStore(t, newTestSessionStore())
	calls := countEnclaveCreates(t)
	signer, ref, err := enclaveChipSource{}.make(dpop.AlgES384)
	assert.Nil(t, signer)
	assert.Nil(t, ref)
	assert.ErrorIs(t, err, errChipAlgorithm)
	assert.Zero(t, *calls)
}

func TestEnclaveChip_NoKeychainIsNoChip(t *testing.T) {
	overrideNoSessionStore(t)
	calls := countEnclaveCreates(t)
	signer, ref, err := enclaveChipSource{}.make(dpop.AlgES256)
	assert.Nil(t, signer)
	assert.Nil(t, ref)
	assert.ErrorIs(t, err, errNoChip)
	assert.Zero(t, *calls, "with no keychain the Secure Enclave must not be asked for a key")
}

func TestEnclaveChip_InProductionSources(t *testing.T) {
	var kinds []string
	for _, src := range defaultDeviceKeyChips() {
		kinds = append(kinds, src.kind())
	}
	assert.Equal(t, []string{deviceKeyKindTPM, deviceKeyKindEnclave}, kinds)
}

// recordEnclaveCreates makes enclaveCreate record the tag of every key it creates (it
// still calls the real Secure Enclave code) for the rest of the test.
func recordEnclaveCreates(t *testing.T) *[]string {
	t.Helper()
	orig := enclaveCreate
	var tags []string
	enclaveCreate = func() (*identity.EnclaveUserKey, error) {
		k, err := orig()
		if err == nil {
			tags = append(tags, k.Tag())
		}
		return k, err
	}
	t.Cleanup(func() { enclaveCreate = orig })
	return &tags
}

// On any host make returns a key or an error. With an error (the macOS CI runners, a
// test binary without the entitlement, a Security status the code does not classify)
// a sign-in ends with a software ES384 key and no enclave key is left; with a key, the
// key signs a proof that verifies, is stored, loads, and is released with its item.
func TestEnclaveChip_SignInOnThisHost(t *testing.T) {
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	useDeviceKeyChips(t, enclaveChipSource{})
	created := recordEnclaveCreates(t)

	signer, ref, mErr := enclaveChipSource{}.make(dpop.AlgES256)
	if mErr != nil {
		t.Logf("no Secure Enclave key on this host: %v", mErr)
		key, err := withNewDeviceKey(func(k *deviceKey) error {
			signAndVerify(t, k)
			return nil
		})
		require.NoError(t, err)
		assert.Equal(t, deviceKeyKindSoftware, key.kind)
		assert.Equal(t, dpop.AlgES384, key.algorithm)
		for _, tag := range *created {
			_, err := identity.OpenEnclaveUserKey(tag)
			assert.ErrorIs(t, err, identity.ErrEnclaveUserKeyNotFound, "no enclave key is left behind")
		}
		return
	}

	t.Log("Secure Enclave key obtained; running lifecycle")
	key, err := chipDeviceKey(deviceKeyKindEnclave, signer, ref)
	require.NoError(t, err)
	t.Cleanup(func() { releaseDeviceKey(key) })
	assert.Equal(t, dpop.AlgES256, key.algorithm)
	signAndVerify(t, key)
	require.NoError(t, storeDeviceKey(key))

	loaded, err := loadDeviceKey(key.thumbprint, key.algorithm)
	require.NoError(t, err)
	signAndVerify(t, loaded)

	tag, err := enclaveRefTag(key.ref)
	require.NoError(t, err)
	require.NoError(t, deleteDeviceKey(key.thumbprint))
	_, err = identity.OpenEnclaveUserKey(tag)
	assert.ErrorIs(t, err, identity.ErrEnclaveUserKeyNotFound, "deleting the session key deletes the enclave key")
}

func TestEnclaveChip_MalformedStoredItemIsUnusable(t *testing.T) {
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	useDeviceKeyChips(t, enclaveChipSource{})

	for name, ref := range map[string]string{
		"malformed tag": `{"tag":"io.cfgms.cfg.session-key.XYZ"}`,
		"steward tag":   `{"tag":"io.cfgms.steward.device-identity"}`,
		"empty tag":     `{"tag":""}`,
		"not an object": `"io.cfgms.cfg.session-key.` + strings.Repeat("a", 32) + `"`,
	} {
		t.Run(name, func(t *testing.T) {
			const thumbprint = "enclave-test-thumbprint"
			item, err := json.Marshal(chipKeyItem{Kind: deviceKeyKindEnclave, Ref: json.RawMessage(ref)})
			require.NoError(t, err)
			require.NoError(t, store.StoreSecret(context.Background(), &interfaces.SecretRequest{
				Key: deviceKeyItem(thumbprint), Value: string(item),
			}))

			_, openErr := enclaveChipSource{}.open(json.RawMessage(ref))
			assert.Error(t, openErr)
			k, err := loadDeviceKey(thumbprint, dpop.AlgES256)
			assert.Nil(t, k)
			assert.True(t, errors.Is(err, errDeviceKeyUnusable))
			assert.NoError(t, deleteDeviceKey(thumbprint), "deleting the item still succeeds")
		})
	}
}
