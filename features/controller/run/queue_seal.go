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

	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// The controller's execution-queue sealing key is one secret shared by every
// node. The keys derived from it encrypt queue entries, key the stored
// de-duplication value and the digest of a signed payload in an audit entry, and
// encrypt the command text of a run record, the configuration of a trigger and the
// entries of the nonce store that need it. Its directory is part of the tenant because
// the database and flat-file secret backends both reject "/" in a secret name.
const (
	queueKeyTenant    = "system/execution-queue"
	queueKeyName      = "sealing-key"
	queueKeyCreatedBy = "cfgms-controller-execution-queue"
	queueKeySize      = 32

	queuePayloadKeyInfo = "cfgms/execution-queue/payload/v1"
	queueDedupKeyInfo   = "cfgms/execution-queue/dedup/v1"
	queueKeyIDInfo      = "cfgms/execution-queue/key-id/v1"
	runTextKeyInfo      = "cfgms/run-store/command-text/v1"
	triggerKeyInfo      = "cfgms/trigger-store/config/v1"
	nonceKeyInfo        = "cfgms/nonce-store/entry/v1"
	auditDigestKeyInfo  = "cfgms/audit/signed-payload/v1"
	queueKeyIDSize      = 8
	queueSealAAD        = "cfgms/execution-queue/v1"
	queueSealVersion    = 1
)

// queueKeyLoadTimeout bounds the secret store calls of one key load. The load
// holds a lock every queue call needs, so a hung backend must not keep it.
const queueKeyLoadTimeout = 15 * time.Second

const (
	queueKeyRetryAfter   = 5 * time.Second
	queueKeyRecheckAfter = time.Minute
)

// errQueueKeyUnavailable wraps every failure to load the sealing key. It concerns
// the node, not one entry.
var errQueueKeyUnavailable = errors.New("execution queue sealing key is not available")

// errSealedUnderAnotherKey means the entry names a sealing secret this node does
// not hold: the secret was lost or replaced, not the entry tampered with.
var errSealedUnderAnotherKey = errors.New("sealed under another key")

// queueKeys are the derived keys of one sealing secret.
type queueKeys struct {
	id       string // names the sealing secret; reveals nothing about it
	aead     cipher.AEAD
	runText  cipher.AEAD // the command text of a run record (run_seal.go)
	trigger  cipher.AEAD // the configuration of a trigger (trigger_seal.go)
	nonce    cipher.AEAD // an entry of the nonce store (nonce_seal.go)
	dedupKey []byte
	auditKey []byte // the digest of a signed payload in an audit entry (audit_digest.go)
}

// sealedPayload is the stored form of an encrypted queue entry. It is JSON so
// that it fits a JSON column as well as a binary one. A payload without the
// Sealed field is the entry itself.
type sealedPayload struct {
	Sealed *sealedEntry `json:"cfgms_sealed_queue_entry"`
}

type sealedEntry struct {
	Version    int    `json:"v"`
	KeyID      string `json:"kid"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// writtenSealedPayload is what seal stores. NotAnEntry has the name of an entry
// field and another type than it, so a build that does not know the sealed format
// fails to decode the payload instead of reading it as an empty entry.
type writtenSealedPayload struct {
	sealedPayload
	NotAnEntry string `json:"timeout"`
}

// queueSealAdditionalData binds a sealed entry to its row and key identifier, so
// that it does not open on another execution or device.
func queueSealAdditionalData(executionID, deviceID, keyID string) []byte {
	return []byte(queueSealAAD + "\x00" + executionID + "\x00" + deviceID + "\x00" + keyID)
}

func (k *queueKeys) seal(executionID, deviceID string, plaintext []byte) ([]byte, error) {
	sealed, err := k.sealWith(k.aead, plaintext, queueSealAdditionalData(executionID, deviceID, k.id))
	if err != nil {
		return nil, err
	}
	return json.Marshal(&writtenSealedPayload{sealedPayload: sealedPayload{Sealed: sealed}, NotAnEntry: "sealed"})
}

func (k *queueKeys) sealWith(aead cipher.AEAD, plaintext, additionalData []byte) (*sealedEntry, error) {
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	return &sealedEntry{
		Version: queueSealVersion, KeyID: k.id, Nonce: nonce,
		Ciphertext: aead.Seal(nil, nonce, plaintext, additionalData),
	}, nil
}

// sealRow returns a copy of row, whose Payload and ParamHash are in the older
// format, with both in sealed form.
func (k *queueKeys) sealRow(row *business.ExecutionQueueEntry) (*business.ExecutionQueueEntry, error) {
	payload, err := k.seal(row.ExecutionID, row.DeviceID, row.Payload)
	if err != nil {
		return nil, err
	}
	sealed := *row
	sealed.Payload = payload
	sealed.ParamHash = k.dedupValue(row.ParamHash)
	return &sealed, nil
}

func (k *queueKeys) open(executionID, deviceID string, sealed *sealedEntry) ([]byte, error) {
	return k.openWith(k.aead, sealed, queueSealAdditionalData(executionID, deviceID, k.id))
}

func (k *queueKeys) openWith(aead cipher.AEAD, sealed *sealedEntry, additionalData []byte) ([]byte, error) {
	if sealed.Version != queueSealVersion || len(sealed.Nonce) != aead.NonceSize() {
		return nil, errors.New("unsupported sealed entry")
	}
	if sealed.KeyID != k.id {
		return nil, errSealedUnderAnotherKey
	}
	plaintext, err := aead.Open(nil, sealed.Nonce, sealed.Ciphertext, additionalData)
	if err != nil {
		return nil, errors.New("sealed entry failed authentication")
	}
	return plaintext, nil
}

// dedupValue is the de-duplication value of a sealed entry: a hash keyed with the
// sealing secret.
func (k *queueKeys) dedupValue(plainHash string) string {
	mac := hmac.New(sha256.New, k.dedupKey)
	mac.Write([]byte(plainHash))
	return hex.EncodeToString(mac.Sum(nil))
}

// queueSealer loads the sealing key on first use and keeps it. A failed load is
// tried again after queueKeyRetryAfter; until then every caller gets its error, so
// callers do not wait for a hung secret store one after another.
type queueSealer struct {
	secrets     secretsif.SecretStore
	logger      logging.Logger
	loadTimeout time.Duration // zero means queueKeyLoadTimeout

	mu       sync.Mutex
	loaded   *queueKeys
	loadedAt time.Time // when loaded was last read, or tried again
	failure  error     // the last load, when it failed at failedAt
	failedAt time.Time
}

// keys returns the keys to seal with and creates the sealing secret when there is
// none.
func (s *queueSealer) keys(ctx context.Context) (*queueKeys, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded != nil {
		return s.loaded, nil
	}
	return s.reload(ctx, true)
}

// existingKeys returns the keys without creating a secret: reading an entry must
// not replace a secret that was lost.
func (s *queueSealer) existingKeys(ctx context.Context) (*queueKeys, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded != nil {
		return s.loaded, nil
	}
	return s.reload(ctx, false)
}

// keysNamed returns the keys for an entry sealed under keyID. When this node holds
// another one it reads the store again, at most once per queueKeyRecheckAfter, in
// case the secret was replaced while the node ran.
func (s *queueSealer) keysNamed(ctx context.Context, keyID string) (*queueKeys, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loaded == nil {
		return s.reload(ctx, false)
	}
	if s.loaded.id != keyID && time.Since(s.loadedAt) >= queueKeyRecheckAfter {
		s.loadedAt = time.Now()
		if _, err := s.reload(ctx, false); err != nil {
			s.logger.Warn("Execution queue: reading the sealing key again failed; the loaded one stays in use",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
	return s.loaded, nil
}

// reload reads the store and keeps the result. The caller holds mu. A missing
// secret is not remembered as a failure, so that the next enqueue creates it.
func (s *queueSealer) reload(ctx context.Context, create bool) (*queueKeys, error) {
	if s.failure != nil && time.Since(s.failedAt) < queueKeyRetryAfter {
		return nil, s.failure
	}
	keys, err := s.load(ctx, create)
	if err != nil {
		if !errors.Is(err, secretsif.ErrSecretNotFound) {
			s.failure, s.failedAt = err, time.Now()
		}
		return nil, err
	}
	s.loaded, s.loadedAt, s.failure = keys, time.Now(), nil
	return keys, nil
}

// load reads the sealing secret, or creates it when create is set, within the load
// timeout, and derives its keys.
func (s *queueSealer) load(ctx context.Context, create bool) (*queueKeys, error) {
	if s.secrets == nil {
		return nil, fmt.Errorf("%w: no secret store", errQueueKeyUnavailable)
	}
	timeout := s.loadTimeout
	if timeout <= 0 {
		timeout = queueKeyLoadTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	secret, created, err := loadQueueSecret(ctx, s.secrets, create)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errQueueKeyUnavailable, err)
	}
	keys, err := deriveQueueKeys(secret)
	if err == nil && created {
		s.logger.Info("Execution queue: created the sealing key", "key_id", keys.id)
	}
	return keys, err
}

// readQueueSecret reads the backing store rather than a cache when it can.
func readQueueSecret(ctx context.Context, store secretsif.SecretStore) (*secretsif.Secret, error) {
	if acc, ok := store.(secretsif.TenantSecretAccessor); ok {
		return acc.GetTenantSecret(ctx, queueKeyTenant, queueKeyName)
	}
	return store.GetSecret(ctx, queueKeyTenant+"/"+queueKeyName)
}

// loadQueueSecret returns the stored sealing secret. When it is absent and create is
// set, it creates it. It always returns what the store holds, so nodes that create at the
// same time all use the one that won. An existing secret is never overwritten.
func loadQueueSecret(ctx context.Context, store secretsif.SecretStore, create bool) (key []byte, created bool, err error) {
	secret, err := readQueueSecret(ctx, store)
	if create && errors.Is(err, secretsif.ErrSecretNotFound) {
		if created, err = createQueueSecret(ctx, store); err != nil {
			return nil, false, err
		}
		secret, err = readQueueSecret(ctx, store)
	}
	if err != nil {
		return nil, false, fmt.Errorf("read secret: %w", err)
	}
	key, err = base64.StdEncoding.DecodeString(secret.Value)
	if err != nil || len(key) != queueKeySize {
		return nil, false, errors.New("stored secret is malformed")
	}
	return key, created, nil
}

// createQueueSecret stores a new sealing secret if none exists. created is false
// when another node created it first.
func createQueueSecret(ctx context.Context, store secretsif.SecretStore) (created bool, err error) {
	key := make([]byte, queueKeySize)
	if _, err := rand.Read(key); err != nil {
		return false, fmt.Errorf("generate secret: %w", err)
	}
	_, created, err = store.CompareAndSwapSecret(ctx, queueKeyTenant+"/"+queueKeyName, 0, &secretsif.SecretRequest{
		Key:         queueKeyName,
		Value:       base64.StdEncoding.EncodeToString(key),
		TenantID:    queueKeyTenant,
		CreatedBy:   queueKeyCreatedBy,
		Description: "CFGMS execution queue sealing key",
		Tags:        []string{"execution_queue_key"},
	})
	if err != nil {
		return false, fmt.Errorf("store secret: %w", err)
	}
	return created, nil
}

func deriveQueueKeys(secret []byte) (*queueKeys, error) {
	aead, err := deriveAEAD(secret, queuePayloadKeyInfo)
	if err != nil {
		return nil, err
	}
	runText, err := deriveAEAD(secret, runTextKeyInfo)
	if err != nil {
		return nil, err
	}
	trigger, err := deriveAEAD(secret, triggerKeyInfo)
	if err != nil {
		return nil, err
	}
	nonce, err := deriveAEAD(secret, nonceKeyInfo)
	if err != nil {
		return nil, err
	}
	dedupKey, err := hkdf.Key(sha256.New, secret, nil, queueDedupKeyInfo, queueKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive de-duplication key: %w", err)
	}
	auditKey, err := hkdf.Key(sha256.New, secret, nil, auditDigestKeyInfo, queueKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive audit digest key: %w", err)
	}
	keyID, err := hkdf.Key(sha256.New, secret, nil, queueKeyIDInfo, queueKeyIDSize)
	if err != nil {
		return nil, fmt.Errorf("derive key identifier: %w", err)
	}
	return &queueKeys{
		id: hex.EncodeToString(keyID), aead: aead, runText: runText, trigger: trigger, nonce: nonce,
		dedupKey: dedupKey, auditKey: auditKey,
	}, nil
}

// deriveAEAD derives the AES-256-GCM key named by info.
func deriveAEAD(secret []byte, info string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, secret, nil, info, queueKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive encryption key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("cipher mode: %w", err)
	}
	return aead, nil
}
