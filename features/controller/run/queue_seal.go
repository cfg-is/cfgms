// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// The controller's execution-queue sealing key is one secret shared by every
// node. Two keys are derived from it: one encrypts queue entries, one keys the
// stored de-duplication value. Its directory is part of the tenant because the
// database and flat-file secret backends both reject "/" in a secret name.
const (
	queueKeyTenant    = "system/execution-queue"
	queueKeyName      = "sealing-key"
	queueKeyCreatedBy = "cfgms-controller-execution-queue"
	queueKeySize      = 32

	queuePayloadKeyInfo = "cfgms/execution-queue/payload/v1"
	queueDedupKeyInfo   = "cfgms/execution-queue/dedup/v1"
	queueKeyIDInfo      = "cfgms/execution-queue/key-id/v1"
	queueKeyIDSize      = 8
	queueSealAAD        = "cfgms/execution-queue/v1"
	queueSealVersion    = 1
)

// queueKeyLoadTimeout bounds the secret store calls of one key load. The load
// holds a lock every queue call needs, so a hung backend must not keep it.
const queueKeyLoadTimeout = 15 * time.Second

// errSealedUnderAnotherKey means the entry names a sealing secret this node does
// not hold: the secret was lost or replaced, not the entry tampered with.
var errSealedUnderAnotherKey = errors.New("sealed under another key")

// queueKeys are the derived keys of one sealing secret.
type queueKeys struct {
	id       string // names the sealing secret; reveals nothing about it
	aead     cipher.AEAD
	dedupKey []byte
}

// sealedPayload is the stored form of an encrypted queue entry. It is JSON so
// that it fits a JSON column as well as a binary one. A payload without the
// Sealed field was written by a previous build and is the plain entry.
type sealedPayload struct {
	Sealed *sealedEntry `json:"cfgms_sealed_queue_entry"`
}

type sealedEntry struct {
	Version    int    `json:"v"`
	KeyID      string `json:"kid"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// queueSealAdditionalData binds a sealed entry to its row and key identifier, so
// that it does not open on another execution or device.
func queueSealAdditionalData(executionID, deviceID, keyID string) []byte {
	return []byte(queueSealAAD + "\x00" + executionID + "\x00" + deviceID + "\x00" + keyID)
}

func (k *queueKeys) seal(executionID, deviceID string, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return json.Marshal(&sealedPayload{Sealed: &sealedEntry{
		Version:    queueSealVersion,
		KeyID:      k.id,
		Nonce:      nonce,
		Ciphertext: k.aead.Seal(nil, nonce, plaintext, queueSealAdditionalData(executionID, deviceID, k.id)),
	}})
}

func (k *queueKeys) open(executionID, deviceID string, sealed *sealedEntry) ([]byte, error) {
	if sealed.Version != queueSealVersion || len(sealed.Nonce) != k.aead.NonceSize() {
		return nil, errors.New("unsupported sealed entry")
	}
	if sealed.KeyID != k.id {
		return nil, errSealedUnderAnotherKey
	}
	plaintext, err := k.aead.Open(nil, sealed.Nonce, sealed.Ciphertext, queueSealAdditionalData(executionID, deviceID, k.id))
	if err != nil {
		return nil, errors.New("sealed entry failed authentication")
	}
	return plaintext, nil
}

// dedupValue is the keyed form of a plain de-duplication hash: without the
// sealing secret it cannot be recomputed from guessed parameters.
func (k *queueKeys) dedupValue(plainHash string) string {
	mac := hmac.New(sha256.New, k.dedupKey)
	mac.Write([]byte(plainHash))
	return hex.EncodeToString(mac.Sum(nil))
}

// queueSealer loads the sealing key on first use. Only a successful load is
// kept, so a secret store that is unavailable for a while is tried again.
type queueSealer struct {
	secrets     secretsif.SecretStore
	loadTimeout time.Duration // zero means queueKeyLoadTimeout

	mu     sync.Mutex
	loaded *queueKeys
}

func (s *queueSealer) keys(ctx context.Context) (*queueKeys, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded != nil {
		return s.loaded, nil
	}
	keys, err := s.load(ctx)
	if err != nil {
		return nil, err
	}
	s.loaded = keys
	return keys, nil
}

// load reads or creates the sealing secret, within the load timeout, and derives
// its keys.
func (s *queueSealer) load(ctx context.Context) (*queueKeys, error) {
	if s.secrets == nil {
		return nil, errors.New("no secret store to hold the execution queue sealing key")
	}
	timeout := s.loadTimeout
	if timeout <= 0 {
		timeout = queueKeyLoadTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	secret, err := loadOrCreateQueueSecret(ctx, s.secrets)
	if err != nil {
		return nil, err
	}
	return deriveQueueKeys(secret)
}

// readQueueSecret reads the backing store rather than a cache when it can.
func readQueueSecret(ctx context.Context, store secretsif.SecretStore) (*secretsif.Secret, error) {
	if acc, ok := store.(secretsif.TenantSecretAccessor); ok {
		return acc.GetTenantSecret(ctx, queueKeyTenant, queueKeyName)
	}
	return store.GetSecret(ctx, queueKeyTenant+"/"+queueKeyName)
}

// loadOrCreateQueueSecret returns the stored sealing secret, creating it when it
// is absent. It always returns what the store holds, so nodes that create at the
// same time all use the one that won. An existing secret is never overwritten.
func loadOrCreateQueueSecret(ctx context.Context, store secretsif.SecretStore) ([]byte, error) {
	secret, err := readQueueSecret(ctx, store)
	if errors.Is(err, secretsif.ErrSecretNotFound) {
		if err := createQueueSecret(ctx, store); err != nil {
			return nil, err
		}
		secret, err = readQueueSecret(ctx, store)
	}
	if err != nil {
		return nil, fmt.Errorf("read execution queue sealing key: %w", err)
	}
	key, err := base64.StdEncoding.DecodeString(secret.Value)
	if err != nil || len(key) != queueKeySize {
		return nil, errors.New("stored execution queue sealing key is malformed")
	}
	return key, nil
}

// createQueueSecret stores a new sealing secret if none exists. Losing the
// create to another node is success.
func createQueueSecret(ctx context.Context, store secretsif.SecretStore) error {
	key := make([]byte, queueKeySize)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("generate execution queue sealing key: %w", err)
	}
	_, _, err := store.CompareAndSwapSecret(ctx, queueKeyTenant+"/"+queueKeyName, 0, &secretsif.SecretRequest{
		Key:         queueKeyName,
		Value:       base64.StdEncoding.EncodeToString(key),
		TenantID:    queueKeyTenant,
		CreatedBy:   queueKeyCreatedBy,
		Description: "CFGMS execution queue sealing key",
		Tags:        []string{"execution_queue_key"},
	})
	if err != nil {
		return fmt.Errorf("store execution queue sealing key: %w", err)
	}
	return nil
}

func deriveQueueKeys(secret []byte) (*queueKeys, error) {
	payloadKey, err := hkdf.Key(sha256.New, secret, nil, queuePayloadKeyInfo, queueKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive payload key: %w", err)
	}
	dedupKey, err := hkdf.Key(sha256.New, secret, nil, queueDedupKeyInfo, queueKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive de-duplication key: %w", err)
	}
	keyID, err := hkdf.Key(sha256.New, secret, nil, queueKeyIDInfo, queueKeyIDSize)
	if err != nil {
		return nil, fmt.Errorf("derive key identifier: %w", err)
	}
	block, err := aes.NewCipher(payloadKey)
	if err != nil {
		return nil, fmt.Errorf("payload cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("payload cipher mode: %w", err)
	}
	return &queueKeys{id: hex.EncodeToString(keyID), aead: aead, dedupKey: dedupKey}, nil
}
