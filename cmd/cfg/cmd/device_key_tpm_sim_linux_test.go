// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build linux && cgo

package cmd

// These tests keep a session's device key in a software TPM
// (pkg/softauthn/tpmkey/tpmkeytest) and drive it through the CLI against the session
// stub of connect_test.go, which verifies every proof with the real verifier.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/session/dpop"
	"github.com/cfgis/cfgms/pkg/softauthn/tpmkey/tpmkeytest"
)

// useSimulatedTPMKeys makes the TPM chip source the only one and the simulator the host
// TPM.
func useSimulatedTPMKeys(t *testing.T) *tpmkeytest.TPM {
	t.Helper()
	sim := startSimTPM(t, tpmkeytest.Options{})
	useDeviceKeyChips(t, tpmChipSource{})
	return sim
}

// p384Refuser sends every command to the simulator but turns the curve of a P-384 key
// template in TPM2_Create into one the simulator does not implement, so the TPM
// answers TPM_RC_CURVE as a chip without P-384 does.
type p384Refuser struct{ *tpmkeytest.TPM }

var p384Tail = []byte{0x00, 0x18, 0x00, 0x0c, 0x00, 0x04, 0x00, 0x10}

func (c *p384Refuser) Send(in []byte) ([]byte, error) {
	if i := bytes.Index(in, p384Tail); i >= 0 {
		in = append([]byte(nil), in...)
		curve := tpm2.TPMECCBNP638
		in[i+4], in[i+5] = byte(curve>>8), byte(curve)
	}
	return c.TPM.Send(in)
}

func storedKind(t *testing.T, e *bindEnv) string {
	t.Helper()
	items := e.keyItems()
	require.Len(t, items, 1)
	item, isChip, err := parseChipKeyItem(e.store.secrets[items[0]])
	require.NoError(t, err)
	if !isChip {
		return deviceKeyKindSoftware
	}
	return item.Kind
}

func TestTPMDeviceKey_StoreLoadSignInSecondProcess(t *testing.T) {
	useSimulatedTPMKeys(t)
	for _, algorithm := range []string{dpop.AlgES384, dpop.AlgES256} {
		t.Run(algorithm, func(t *testing.T) {
			store := newTestSessionStore()
			overrideSessionStore(t, store)
			k, err := makeChipKey(tpmChipSource{}, algorithm)
			require.NoError(t, err)
			require.Equal(t, algorithm, k.algorithm)
			require.NoError(t, storeDeviceKey(k))

			value := store.secrets[deviceKeyItem(k.thumbprint)]
			assert.Less(t, len(value), 2560)
			_, softErr := parseSoftwareValue(value)
			assert.Error(t, softErr, "the item is not a software key")
			var item chipKeyItem
			require.NoError(t, json.Unmarshal([]byte(value), &item))
			var ref tpmKeyRef
			require.NoError(t, json.Unmarshal(item.Ref, &ref))
			_, err = x509.ParsePKCS8PrivateKey(ref.Private)
			assert.Error(t, err, "the private blob is TPM-wrapped, not a key")

			loaded, err := loadDeviceKey(k.thumbprint, k.algorithm) // a second process
			require.NoError(t, err)
			assert.Equal(t, deviceKeyKindTPM, loaded.kind)
			assert.True(t, loaded.thumbprint == k.thumbprint)
			signAndVerify(t, loaded)
			signAndVerify(t, k)
		})
	}
}

func parseSoftwareValue(value string) (*deviceKey, error) {
	if _, isChip, _ := parseChipKeyItem(value); isChip {
		return nil, errors.New("chip item")
	}
	return parseDeviceKeyItem(value)
}

func TestTPMDeviceKey_ConnectBindsToTheTPMKey(t *testing.T) {
	useSimulatedTPMKeys(t)
	e := newBindEnv(t)
	require.NoError(t, e.connect("chip"))

	issued := e.stub.requestsTo(http.MethodPost, "/api/v1/sessions")
	require.Len(t, issued, 1)
	rec := e.record(t)
	assert.Equal(t, dpop.AlgES384, rec.KeyAlgorithm)
	assert.Equal(t, issued[0].thumbprint, rec.KeyThumbprint)
	assert.Equal(t, deviceKeyKindTPM, storedKind(t, e))

	for range 2 {
		status, err := e.command()
		require.NoError(t, err)
		assert.Equal(t, http.StatusOK, status)
		log := e.stub.requestLog()
		last := log[len(log)-1]
		assert.Equal(t, "DPoP", last.scheme)
		assert.Equal(t, issued[0].thumbprint, last.thumbprint)
	}
}

// TestTPMDeviceKey_ConnectWritesNoKeyToAFile proves a chip key is never written to a
// file: after `cfg connect` with the TPM and a following command, no file of the
// config or credential directory holds the TPM blobs or the key's thumbprint, raw or
// base64. The files the connect flow writes (connection registry, encrypted
// credential) are listed, so the check is not vacuous.
func TestTPMDeviceKey_ConnectWritesNoKeyToAFile(t *testing.T) {
	useSimulatedTPMKeys(t)
	e := newBindEnv(t)
	require.NoError(t, e.connect("chip"))
	status, err := e.command()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, status)

	rec := e.record(t)
	var item chipKeyItem
	require.NoError(t, json.Unmarshal([]byte(e.store.secrets[deviceKeyItem(rec.KeyThumbprint)]), &item))
	require.Equal(t, deviceKeyKindTPM, item.Kind)
	var ref tpmKeyRef
	require.NoError(t, json.Unmarshal(item.Ref, &ref))
	require.NotEmpty(t, ref.Private)
	require.NotEmpty(t, ref.Public)

	secrets := map[string][]byte{
		"private blob":          ref.Private,
		"public blob":           ref.Public,
		"private blob (base64)": []byte(base64.StdEncoding.EncodeToString(ref.Private)),
		"public blob (base64)":  []byte(base64.StdEncoding.EncodeToString(ref.Public)),
		"thumbprint":            []byte(rec.KeyThumbprint),
	}
	var files []string
	for _, dir := range []string{e.configDir, e.credDir} {
		require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			files = append(files, path)
			content, rErr := os.ReadFile(path) // #nosec G304 -- a file of the test's temp dir
			require.NoError(t, rErr)
			for name, secret := range secrets {
				assert.False(t, bytes.Contains(content, secret), "%s holds the %s", path, name)
			}
			return nil
		}))
	}
	t.Logf("files written: %v", files)
	require.NotEmpty(t, files, "the connect flow writes its usual files")
}

func TestTPMDeviceKey_TPMWithoutP384BindsWithItsP256Key(t *testing.T) {
	sim := startSimTPM(t, tpmkeytest.Options{})
	useTPMOpener(t, func() (transport.TPMCloser, error) { return &p384Refuser{sim}, nil })
	useDeviceKeyChips(t, tpmChipSource{})
	e := newBindEnv(t)
	require.NoError(t, e.connect("p256"))

	assert.Equal(t, dpop.AlgES256, e.record(t).KeyAlgorithm)
	assert.Equal(t, deviceKeyKindTPM, storedKind(t, e), "the TPM's P-256 key, not a software P-384 key")
	status, err := e.command()
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, status)
}

func TestTPMDeviceKey_LostChipKeyIsNotUsed(t *testing.T) {
	cases := map[string]func(t *testing.T, sim *tpmkeytest.TPM){
		"storage seed changed": func(t *testing.T, sim *tpmkeytest.TPM) {
			_, err := tpm2.Clear{AuthHandle: tpm2.TPMRHPlatform}.Execute(sim)
			require.NoError(t, err)
		},
		"device cannot be opened": func(t *testing.T, _ *tpmkeytest.TPM) { useTPMOpener(t, noTPM) },
	}
	for name, lose := range cases {
		t.Run(name, func(t *testing.T) {
			sim := useSimulatedTPMKeys(t)
			e := newBindEnv(t)
			require.NoError(t, e.connect("lost"))
			before := len(e.stub.requestLog())

			lose(t, sim)
			status, err := e.command()

			require.Error(t, err)
			assert.Zero(t, status)
			assert.ErrorIs(t, err, errDeviceKeyUnusable)
			assert.Equal(t, lostKeyMessage("lost"), err.Error())
			assert.Len(t, e.stub.requestLog(), before, "nothing was sent to the controller")
		})
	}
}

func TestTPMDeviceKey_ConnectWithNoKeychainRevokesWithTheTPMKey(t *testing.T) {
	useSimulatedTPMKeys(t)
	e := newBindEnv(t)
	overrideSessionStore(t, nil)

	err := e.connect("nochip")
	require.Error(t, err)
	assert.ErrorIs(t, err, errSessionStoreUnavailable)

	issued := e.stub.requestsTo(http.MethodPost, "/api/v1/sessions")
	require.Len(t, issued, 1)
	assert.Equal(t, dpop.AlgES384, issued[0].algorithm, "the key was a TPM key of the strongest algorithm")
	revokes := e.stub.requestsTo(http.MethodDelete, "/api/v1/sessions/sess-test-id")
	require.Len(t, revokes, 1, "the session just issued is revoked")
	assert.Equal(t, issued[0].thumbprint, revokes[0].thumbprint, "with a valid proof of the TPM key")
	assert.Equal(t, http.StatusOK, revokes[0].status)
}

func TestTPMDeviceKey_DisconnectRevokesWithProofAndRemovesRecordAndKey(t *testing.T) {
	useSimulatedTPMKeys(t)
	e := newBindEnv(t)
	require.NoError(t, e.connect("bye"))
	thumb := e.record(t).KeyThumbprint
	require.Equal(t, deviceKeyKindTPM, storedKind(t, e))

	var err error
	_ = captureStdoutQuiet(func() { err = runDisconnect(disconnectCmd, nil) })
	require.NoError(t, err)

	revokes := e.stub.requestsTo(http.MethodDelete, "/api/v1/sessions/sess-test-id")
	require.Len(t, revokes, 1)
	assert.Equal(t, "DPoP", revokes[0].scheme)
	assert.Equal(t, thumb, revokes[0].thumbprint)
	assert.Equal(t, http.StatusOK, revokes[0].status)
	_, getErr := e.store.GetSecret(context.Background(), sessionTokenKey)
	assert.ErrorIs(t, getErr, interfaces.ErrSecretNotFound)
	assert.Empty(t, e.keyItems())
}
