// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A run record stored by an earlier release may carry the set-up grant fields of a
// trigger's run (setup_grant_permissions, setup_grant_trigger_id). The set-up grant is
// gone: such a record still loads, the old fields are ignored and nothing re-emits them.
func TestRunRecord_StoredSetupGrantFieldsAreIgnored(t *testing.T) {
	stored := `{"started_by":{"kind":"trigger","id":"trig-1"},"authority":"owner","version":"1.0.0",` +
		`"setup_grant_permissions":["steward:list"],"setup_grant_trigger_id":"trig-1"}`
	var rec RunRecord
	require.NoError(t, json.Unmarshal([]byte(stored), &rec))
	assert.Equal(t, RunInitiator{Kind: RunInitiatorTrigger, ID: "trig-1"}, rec.StartedBy)
	assert.Equal(t, RunAuthorityOwner, rec.Authority)
	assert.Equal(t, "1.0.0", rec.Version)

	out, err := json.Marshal(rec)
	require.NoError(t, err)
	assert.NotContains(t, string(out), "setup_grant")
}
