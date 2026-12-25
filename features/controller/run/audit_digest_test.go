// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// Two nodes of a controller give one payload the same digest. Another tenant, another
// payload and another controller secret each give another one.
func TestPayloadDigester_DigestIsKeyedAndPerTenant(t *testing.T) {
	ctx := context.Background()
	backend := NewTestSecretBackend(t)
	payload := []byte("echo hello")
	digest := func(secrets secretsif.SecretStore, tenant string, payload []byte) (value, keyID string) {
		t.Helper()
		value, keyID, err := NewPayloadDigester(secrets, nil).Digest(ctx, tenant, payload)
		require.NoError(t, err)
		assert.Regexp(t, `^[0-9a-f]{64}$`, value)
		assert.Regexp(t, `^[0-9a-f]{16}$`, keyID)
		return value, keyID
	}

	want, keyID := digest(backend.Store(t), "tenant-x", payload)
	again, sameKey := digest(backend.Store(t), "tenant-x", payload)
	assert.Equal(t, want, again)
	assert.Equal(t, keyID, sameKey)
	for name, other := range map[string][]string{
		"tenant":  {"tenant-y", "echo hello"},
		"payload": {"tenant-x", "echo hello "},
		"split":   {"tenant-xecho", " hello"},
	} {
		value, _ := digest(backend.Store(t), other[0], []byte(other[1]))
		assert.NotEqual(t, want, value, name)
	}
	value, otherKey := digest(NewTestSecretBackend(t).Store(t), "tenant-x", payload)
	assert.NotEqual(t, want, value)
	assert.NotEqual(t, keyID, otherKey)
}

// The digest is the one that docs/architecture/operating-model.md defines, so it can be
// computed again from the controller secret.
func TestPayloadDigester_GoldenDigest(t *testing.T) {
	secret := make([]byte, queueKeySize)
	for i := range secret {
		secret[i] = byte(i)
	}
	keys, err := deriveQueueKeys(secret)
	require.NoError(t, err)
	digester := &PayloadDigester{sealer: queueSealer{loaded: keys}}
	digest, keyID, err := digester.Digest(context.Background(), "tenant-x", []byte("echo hello"))
	require.NoError(t, err)
	assert.Equal(t, "c3a6328c13d809771cbcec901cdcdc29179414f7cfefa08393c0a465d8fba1c5", digest)
	assert.Equal(t, keys.id, keyID)
}

func TestPayloadDigester_WithoutTheKey(t *testing.T) {
	var none *PayloadDigester
	_, _, err := none.Digest(context.Background(), "tenant-x", []byte("text-of-the-payload"))
	require.Error(t, err)
	backend := NewTestSecretBackend(t)
	_, _, err = NewPayloadDigester(backend.Store(t), nil).Digest(context.Background(), "tenant-x", nil)
	require.NoError(t, err)
	for name, secrets := range map[string]secretsif.SecretStore{
		"no store":   nil,
		"unreadable": backend.WithoutKeyFile(t).Store(t),
	} {
		digest, keyID, err := NewPayloadDigester(secrets, nil).Digest(context.Background(), "tenant-x", []byte("text-of-the-payload"))
		require.ErrorIs(t, err, errQueueKeyUnavailable, name)
		assert.NotContains(t, err.Error(), "text-of-the-payload", name)
		assert.Empty(t, digest, name)
		assert.Empty(t, keyID, name)
	}
}
