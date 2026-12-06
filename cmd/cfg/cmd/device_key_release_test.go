// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// countingChip is the selection tests' softChip (real ECDSA keys) that also counts the
// deletes of each key it made, as a persistent chip (the Windows platform key store)
// would need them: a key must be released exactly once, and only when abandoned.
type countingChip struct {
	*softChip
	mu      sync.Mutex
	deletes map[string]int // by key id (thumbprint)
}

func newCountingChip() *countingChip {
	return &countingChip{
		softChip: &softChip{name: "counting", algorithms: []string{dpop.AlgES384, dpop.AlgES256}},
		deletes:  map[string]int{},
	}
}

func (c *countingChip) delete(ref json.RawMessage) error {
	var r struct{ ID string }
	if err := json.Unmarshal(ref, &r); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deletes[r.ID]++
	return nil
}

func (c *countingChip) deleted(k *deviceKey) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deletes[k.thumbprint]
}

// newCountingChipKey installs a counting chip and makes one key in it.
func newCountingChipKey(t *testing.T) (*countingChip, *deviceKey) {
	t.Helper()
	chip := newCountingChip()
	useDeviceKeyChips(t, chip)
	k, err := makeChipKey(chip, dpop.AlgES384)
	require.NoError(t, err)
	return chip, k
}

// revokeController is a TLS test controller that accepts a session revoke and records
// whether the chip still held the key whose proof the revoke carried.
type revokeController struct {
	srv       *httptest.Server
	verifier  *proofVerifier
	mu        sync.Mutex
	revokes   int
	keyLiveAt []bool
}

func newRevokeController(t *testing.T, chip *countingChip) *revokeController {
	t.Helper()
	rc := &revokeController{verifier: newProofVerifier()}
	rc.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		thumbprint, _, err := rc.verifier.check(r)
		if r.Method != http.MethodDelete || err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		chip.mu.Lock()
		live := chip.deletes[thumbprint] == 0
		chip.mu.Unlock()
		rc.mu.Lock()
		rc.revokes++
		rc.keyLiveAt = append(rc.keyLiveAt, live)
		rc.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(rc.srv.Close)
	return rc
}

func (rc *revokeController) record() *sessionRecord {
	return &sessionRecord{
		Token: "issued-token", SessionID: "sess-1", ControllerURL: rc.srv.URL, ConnectionName: "name",
		AbsoluteExpiry: time.Now().Add(time.Hour),
		CACertPEM:      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rc.srv.Certificate().Raw})),
	}
}

// TestStoreIssuedSession_StoreFailureReleasesTheKeyOnce proves a session that cannot
// be stored is revoked with its key and the key is released exactly once afterwards,
// whichever write failed, and that no item is left.
func TestStoreIssuedSession_StoreFailureReleasesTheKeyOnce(t *testing.T) {
	for _, failing := range []string{"record", "key item", "no keychain"} {
		t.Run(failing, func(t *testing.T) {
			chip, k := newCountingChipKey(t)
			rc := newRevokeController(t, chip)
			inner := newTestSessionStore()
			switch failing {
			case "record":
				overrideSessionStore(t, recordWriteFails{testSessionStore: inner, key: sessionTokenKey})
			case "key item":
				overrideSessionStore(t, recordWriteFails{testSessionStore: inner, key: deviceKeyItem(k.thumbprint)})
			default:
				overrideNoSessionStore(t)
			}
			err := storeIssuedSession(rc.record(), k, 0, false, "")
			require.Error(t, err)
			assert.Equal(t, 1, chip.deleted(k), "the abandoned key is released exactly once")
			assert.Equal(t, 1, rc.revokes, "the session is revoked")
			assert.Equal(t, []bool{true}, rc.keyLiveAt, "the revoke is signed before the key is released")
			assert.Empty(t, inner.secrets, "no item is left")
		})
	}
}

func TestStoreIssuedSession_SuccessKeepsTheKey(t *testing.T) {
	chip, k := newCountingChipKey(t)
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	require.NoError(t, storeIssuedSession(&sessionRecord{Token: "t", SessionID: "s", ControllerURL: "https://c.example.test"}, k, 0, false, ""))
	assert.Equal(t, 0, chip.deleted(k))
	assert.Contains(t, store.secrets, deviceKeyItem(k.thumbprint))

	loaded, err := loadDeviceKey(k.thumbprint, k.algorithm)
	require.NoError(t, err)
	assert.Equal(t, "counting", loaded.kind)
}

// TestWithNewDeviceKey_RefusedAlgorithmReleasesThatKey proves the key of a sign-in the
// controller refused for its algorithm is released once and the key used is not.
func TestWithNewDeviceKey_RefusedAlgorithmReleasesThatKey(t *testing.T) {
	chip := newCountingChip()
	useDeviceKeyChips(t, chip)
	var refused *deviceKey
	key, err := withNewDeviceKey(func(k *deviceKey) error {
		if k.algorithm == dpop.AlgES384 {
			refused = k
			return &proofRefusedError{algorithms: []string{dpop.AlgES256}}
		}
		return nil
	})
	require.NoError(t, err)
	require.NotNil(t, refused)
	assert.Equal(t, 1, chip.deleted(refused))
	assert.Equal(t, 0, chip.deleted(key))
	assert.Equal(t, "counting", key.kind)
}

// TestBoundSession_DeleteAndReplaceReleaseTheOldKey proves the chip key of a stored
// session is released once when the session is deleted or replaced, and the new one
// is kept.
func TestBoundSession_DeleteAndReplaceReleaseTheOldKey(t *testing.T) {
	chip, first := newCountingChipKey(t)
	second, err := makeChipKey(chip, dpop.AlgES384)
	require.NoError(t, err)
	store := newTestSessionStore()
	overrideSessionStore(t, store)

	require.NoError(t, storeBoundSession(sessionTokenKey, sizedRecord(), first))
	require.NoError(t, storeBoundSession(sessionTokenKey, sizedRecord(), second))
	assert.Equal(t, 1, chip.deleted(first), "the replaced session's key is released")
	assert.Equal(t, 0, chip.deleted(second))

	require.NoError(t, deleteBoundSession(sessionTokenKey))
	assert.Equal(t, 1, chip.deleted(second), "the deleted session's key is released")
	assert.Equal(t, 1, chip.deleted(first))
	assert.Empty(t, store.secrets)
}

// TestReleaseUnstoredDeviceKey proves a key an item names is left to the item, and a
// key no item names is released once.
func TestReleaseUnstoredDeviceKey(t *testing.T) {
	chip, k := newCountingChipKey(t)
	store := newTestSessionStore()
	overrideSessionStore(t, store)
	require.NoError(t, storeDeviceKey(k))
	releaseUnstoredDeviceKey(k)
	assert.Equal(t, 0, chip.deleted(k), "a stored key is released through its item")

	require.NoError(t, deleteDeviceKey(k.thumbprint))
	assert.Equal(t, 1, chip.deleted(k))

	unstored, err := makeChipKey(chip, dpop.AlgES256)
	require.NoError(t, err)
	releaseUnstoredDeviceKey(unstored)
	assert.Equal(t, 1, chip.deleted(unstored), "an unstored key is released directly")

	soft := newTestDeviceKey(t)
	releaseUnstoredDeviceKey(soft)
	releaseUnstoredDeviceKey(nil)
	releaseDeviceKey(nil)
}
