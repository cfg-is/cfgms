// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// TestSharedQueueStore_OldEntryWithAPIKeyFieldsRunsWithoutKey decodes a queue row
// payload written by an older build, which still carries generate_api_key,
// api_key_ttl and api_key_permissions, through the shared queue store's decode
// path. The entry decodes, and the real queue prepares it with no CFGMS_API_KEY in
// the environment: a script run is never given an API key.
func TestSharedQueueStore_OldEntryWithAPIKeyFieldsRunsWithoutKey(t *testing.T) {
	now := time.Now().UTC()
	payload := fmt.Sprintf(`{
		"execution_id": "exec-old", "device_id": "dev-old", "tenant_id": "tenant-x",
		"script_ref": "", "shell": "bash", "timeout": 60000000000,
		"queued_at": %q, "expires_at": %q, "state": "queued", "param_hash": "hash-old",
		"generate_api_key": true, "api_key_ttl": 3600000000000,
		"api_key_permissions": ["script:callback", "script:status", "script:log"],
		"environment": {"APP_MODE": "nightly"},
		"metadata": {"tenant_id": "tenant-x", "inline_script_content": "echo hi"}
	}`, now.Format(time.RFC3339Nano), now.Add(time.Hour).Format(time.RFC3339Nano))

	entry, err := (&sharedQueueStore{}).decode(&business.ExecutionQueueEntry{
		ExecutionID: "exec-old", DeviceID: "dev-old", ParamHash: "hash-old",
		State: string(scriptmodule.QueueStateQueued), QueuedAt: now, ExpiresAt: now.Add(time.Hour),
		Payload: []byte(payload),
	})
	require.NoError(t, err, "an entry carrying the old API key fields still decodes")

	store := scriptmodule.NewInMemoryQueueStore()
	require.NoError(t, store.Enqueue(entry))
	queue := scriptmodule.NewExecutionQueue(scriptmodule.NewExecutionMonitor(), 0, store, nil, 0)
	t.Cleanup(queue.Stop)

	dequeued, err := queue.DequeueForDevice("dev-old")
	require.NoError(t, err)
	require.Len(t, dequeued, 1)

	prepared, err := queue.PrepareExecutionForDevice(context.Background(), "dev-old", "tenant-x", dequeued[0])
	require.NoError(t, err)
	assert.Equal(t, "echo hi", prepared.ScriptContent)
	assert.Equal(t, map[string]string{"APP_MODE": "nightly"}, prepared.Environment)
	assert.NotContains(t, prepared.Environment, "CFGMS_API_KEY")
}
