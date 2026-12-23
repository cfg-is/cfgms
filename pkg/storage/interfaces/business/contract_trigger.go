// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package business

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TriggerConfigUpgradeStoreContract verifies that a TriggerStore pages through the
// configurations that are not encrypted and replaces one without touching anything else.
// The store may hold other triggers; nothing else may write to it meanwhile.
func TriggerConfigUpgradeStoreContract(t *testing.T, store TriggerStore) {
	t.Helper()
	ctx := context.Background()
	upgrade, ok := store.(TriggerConfigUpgradeStore)
	require.True(t, ok, "the store must implement TriggerConfigUpgradeStore")

	allowed, err := upgrade.AllowSealedConfig(ctx)
	require.NoError(t, err)
	asked, err := upgrade.SealedConfigAllowed(ctx)
	require.NoError(t, err)
	assert.Equal(t, allowed, asked)

	prefix := "upgrade-" + strconv.FormatInt(time.Now().UnixNano(), 10) + "-"
	sealed := []byte(SealedTriggerConfigPrefix + `{}}`)
	payloads := map[string][]byte{
		"a": []byte(`{"n":"a"}`), "b": nil, "c": sealed, "d": []byte(`{"n":"d"}`), "e": []byte("\x00\xff not JSON"),
	}
	created := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	for id, payload := range payloads {
		status := "active"
		if id == "d" {
			status = "inactive"
		}
		require.NoError(t, store.StoreTrigger(ctx, &TriggerRecord{
			ID: prefix + id, TenantID: "tenant-" + id, Name: "name-" + id, Type: "webhook", Status: status,
			WorkflowName: "wf", CreatedAt: created, WebhookPath: "/hooks/" + id, WebhookMethod: []string{"POST"},
			BearerTokenRef: "ref-bearer", HMACSecretRef: "ref-hmac", APICredentialRef: "ref-api",
			BasicUsernameRef: "ref-user", BasicCredentialRef: "ref-pass", ConfigPayload: payload,
		}))
		t.Cleanup(func() { _ = store.DeleteTrigger(context.Background(), prefix+id) })
	}
	config := func(id string) TriggerConfig {
		return TriggerConfig{TriggerID: prefix + id, TenantID: "tenant-" + id, Payload: payloads[id]}
	}

	page, err := upgrade.ListUnsealedConfigs(ctx, prefix, 2)
	require.NoError(t, err)
	assert.Equal(t, []TriggerConfig{config("a"), config("d")}, page)
	page, err = upgrade.ListUnsealedConfigs(ctx, prefix+"d", 1)
	require.NoError(t, err)
	assert.Equal(t, []TriggerConfig{config("e")}, page)

	get := func(id string) *TriggerRecord {
		record, err := store.GetTrigger(ctx, prefix+id)
		require.NoError(t, err)
		return record
	}
	for _, id := range []string{"a", "d", "e"} {
		want := get(id)
		require.NoError(t, upgrade.ReplaceConfig(ctx, prefix+id, []byte(`{"n":"before"}`), sealed))
		assert.Equal(t, want, get(id), "a configuration that changed since is left alone")
		require.NoError(t, upgrade.ReplaceConfig(ctx, prefix+id, payloads[id], sealed))
		want.ConfigPayload = sealed
		assert.Equal(t, want, get(id), "only the configuration changes")
	}
	require.NoError(t, upgrade.ReplaceConfig(ctx, prefix+"absent", payloads["a"], sealed))
	_, err = store.GetTrigger(ctx, prefix+"absent")
	require.ErrorIs(t, err, ErrTriggerNotFound)

	page, err = upgrade.ListUnsealedConfigs(ctx, prefix, 1)
	require.NoError(t, err)
	for _, left := range page {
		assert.NotContains(t, left.TriggerID, prefix)
	}
}
