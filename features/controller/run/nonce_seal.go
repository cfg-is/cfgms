// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// sealedNonce is the stored form of an encrypted nonce store entry. Its JSON starts with
// sealedNoncePrefix. NotAnEntry has the name of a field that every pending record has and
// another type than it, so a build that does not know the encrypted form fails to decode
// it and refuses the request.
type sealedNonce struct {
	Sealed     *sealedEntry `json:"cfgms_sealed_nonce"`
	NotAnEntry int          `json:"expires"`
}

const (
	sealedNoncePrefix = `{"cfgms_sealed_nonce":`
	nonceEntryAAD     = "cfgms/nonce-store/entry/v1"

	// requestKeyLoadTimeout bounds a read of the key while a person waits for the answer.
	requestKeyLoadTimeout = 5 * time.Second
)

// nonceEntryAdditionalData binds a sealed entry to the key it is stored under and to the
// key identifier.
func nonceEntryAdditionalData(nonceKey, keyID string) []byte {
	return []byte(nonceEntryAAD + "\x00" + nonceKey + "\x00" + keyID)
}

// sealedNonceStore encrypts the entries whose key has one of the prefixes before the
// store it wraps, and opens them after. Other entries pass through.
type sealedNonceStore struct {
	business.NonceStore
	sealer   queueSealer
	logger   logging.Logger
	prefixes []string
}

// NewSealedNonceStore returns store with the entries under keyPrefixes encrypted. secrets
// holds the controller secret the key is derived from; without it such an entry is
// neither stored nor consumed, and the caller gets an error. An entry that does not open
// is consumed and reported as not found. A nil store is returned as nil.
func NewSealedNonceStore(store business.NonceStore, secrets secretsif.SecretStore, logger logging.Logger, keyPrefixes ...string) business.NonceStore {
	if store == nil {
		return nil
	}
	logger = loggerOrNoop(logger)
	return &sealedNonceStore{
		NonceStore: store,
		sealer:     queueSealer{secrets: secrets, logger: logger, loadTimeout: requestKeyLoadTimeout},
		logger:     logger,
		prefixes:   keyPrefixes,
	}
}

// sealedPrefix returns the prefix that makes an entry under key an encrypted one.
func (s *sealedNonceStore) sealedPrefix(key string) (string, bool) {
	for _, prefix := range s.prefixes {
		if strings.HasPrefix(key, prefix) {
			return prefix, true
		}
	}
	return "", false
}

// PutNonce implements business.NonceStore.
func (s *sealedNonceStore) PutNonce(ctx context.Context, key string, entry []byte, ttl time.Duration) error {
	if _, ok := s.sealedPrefix(key); ok {
		stored, err := s.storedForm(ctx, key, entry)
		if err != nil {
			return fmt.Errorf("the entry was not stored: %w", err)
		}
		entry = stored
	}
	return s.NonceStore.PutNonce(ctx, key, entry, ttl)
}

// storedForm returns the form in which entry is stored: encrypted, or as it is while a
// node that does not read encrypted entries is live. The key is needed in both cases.
func (s *sealedNonceStore) storedForm(ctx context.Context, nonceKey string, entry []byte) ([]byte, error) {
	// A canceled request must not leave a failed key load behind for the others.
	keys, err := s.sealer.keys(context.WithoutCancel(ctx))
	if err != nil {
		return nil, err
	}
	if shared, ok := s.NonceStore.(business.SealedNonceStore); ok {
		allowed, err := shared.SealedNoncesAllowed(ctx)
		if err != nil {
			return nil, err
		}
		if !allowed {
			return entry, nil
		}
	}
	sealed, err := keys.sealWith(keys.nonce, entry, nonceEntryAdditionalData(nonceKey, keys.id))
	if err != nil {
		return nil, err
	}
	return json.Marshal(&sealedNonce{Sealed: sealed})
}

// GetAndConsumeNonce implements business.NonceStore. While the key cannot be loaded, an
// entry stays in the store.
func (s *sealedNonceStore) GetAndConsumeNonce(ctx context.Context, key string) ([]byte, bool, error) {
	prefix, ok := s.sealedPrefix(key)
	if !ok {
		return s.NonceStore.GetAndConsumeNonce(ctx, key)
	}
	// Without a stored key nothing is encrypted, so ErrSecretNotFound is no reason to stop.
	if _, err := s.sealer.existingKeys(context.WithoutCancel(ctx)); err != nil && !errors.Is(err, secretsif.ErrSecretNotFound) {
		return nil, false, err
	}
	stored, found, err := s.NonceStore.GetAndConsumeNonce(ctx, key)
	if err != nil || !found || !bytes.HasPrefix(stored, []byte(sealedNoncePrefix)) {
		return stored, found, err
	}
	entry, err := s.openEntry(ctx, key, stored)
	if err != nil {
		s.logger.Warn("Nonce store: an entry does not open and is refused",
			"kind", prefix, "error", logging.SanitizeLogValue(err.Error()))
		return nil, false, nil
	}
	return entry, true, nil
}

func (s *sealedNonceStore) openEntry(ctx context.Context, nonceKey string, stored []byte) ([]byte, error) {
	var envelope sealedNonce
	if err := json.Unmarshal(stored, &envelope); err != nil || envelope.Sealed == nil {
		return nil, errors.New("not an encrypted entry")
	}
	keys, err := s.sealer.keysNamed(context.WithoutCancel(ctx), envelope.Sealed.KeyID)
	if err != nil {
		return nil, err
	}
	return keys.openWith(keys.nonce, envelope.Sealed, nonceEntryAdditionalData(nonceKey, keys.id))
}

const (
	// nonceExpiryMargin is how long an entry stays after it expired. Each node sets and
	// compares the expiry with its own clock, so a node must not remove what is still
	// valid by the clock of another.
	nonceExpiryMargin = 5 * time.Minute

	nonceCleanupInterval = 5 * time.Minute
)

// StartNonceCleanup removes the expired entries of store in the background, whatever
// their form and whichever version stored them: at once, then every 5 minutes. stop ends
// the cleanup and waits for it; it may be called more than once, and it does not close
// store. A nil store is left alone.
func StartNonceCleanup(store business.NonceStore, logger logging.Logger) (stop func()) {
	return startNonceCleanup(store, logger, conversionPace{rest: nonceCleanupInterval, retry: nonceCleanupInterval})
}

func startNonceCleanup(store business.NonceStore, logger logging.Logger, pace conversionPace) (stop func()) {
	if store == nil {
		return func() {}
	}
	logger = loggerOrNoop(logger)
	return startConversion(pace, func(ctx context.Context) error {
		removed, err := store.RemoveNoncesExpiredBefore(ctx, time.Now().Add(-nonceExpiryMargin))
		if removed > 0 {
			logger.Debug("Nonce store: removed expired entries", "count", removed)
		}
		return err
	}, nil, func(err error) {
		if err != nil {
			logger.Warn("Nonce store: expired entries are not all removed",
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}).stop
}
