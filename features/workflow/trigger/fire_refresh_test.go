// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package trigger

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

func refusedRec(reason string, at time.Time) FireRecord {
	return FireRecord{At: at, Outcome: FireOutcomeRefused, Reason: reason}
}

// TestFireRecord_EveryNodeAnswersTheStoredOne: a fire recorded through node A does not
// change updated_at, and node B still answers it on its next read, without registering
// the trigger again.
func TestFireRecord_EveryNodeAnswersTheStoredOne(t *testing.T) {
	a, b, _, store, _ := twoNodesWithStores(t, time.Hour)
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	require.NoError(t, a.CreateTrigger(ctx, scheduleTrigger("n-1")))
	_, err := b.GetTrigger(ctx, "n-1")
	require.NoError(t, err)
	armed := scheduledOn(t, b)["n-1"]
	require.NotNil(t, armed)
	before := storedRecordOf(t, store, "n-1").UpdatedAt

	at := time.Now().UTC().Truncate(time.Second)
	require.NoError(t, a.RecordTriggerFire(context.Background(), "n-1", refusedRec(FireReasonOwnerUnknown, at), nil))
	got, err := b.GetTrigger(ctx, "n-1")
	require.NoError(t, err)
	require.NotNil(t, got.LastFire)
	assert.Equal(t, FireReasonOwnerUnknown, got.LastFire.Reason)
	listed, err := b.ListTriggers(ctx, &TriggerFilter{})
	require.NoError(t, err)
	require.Len(t, listed, 1)
	require.NotNil(t, listed[0].LastFire)
	assert.Equal(t, FireReasonOwnerUnknown, listed[0].LastFire.Reason)

	require.NoError(t, a.RecordTriggerFire(context.Background(), "n-1", refusedRec(FireReasonNoPinnedVersion, at.Add(time.Second)), nil))
	got, err = b.GetTrigger(ctx, "n-1")
	require.NoError(t, err)
	require.NotNil(t, got.LastFire)
	assert.Equal(t, FireReasonNoPinnedVersion, got.LastFire.Reason)
	b.mutex.RLock()
	assert.Len(t, b.triggers["n-1"].RecentFires, 2, "the history is refreshed with the last fire")
	b.mutex.RUnlock()

	assert.Same(t, armed, scheduledOn(t, b)["n-1"], "node B keeps its registration")
	assert.True(t, before.Equal(storedRecordOf(t, store, "n-1").UpdatedAt))
	assert.True(t, before.Equal(got.UpdatedAt))
}

// TestFireRecord_ReplacedCopyIsReadAgain: a node whose copy was replaced by an older
// fire record than the stored one (its own fire written before another node's) converges
// to the stored one, also when it has already read that stored payload.
func TestFireRecord_ReplacedCopyIsReadAgain(t *testing.T) {
	a, b, _ := twoNodes(t, time.Hour)
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	require.NoError(t, a.CreateTrigger(ctx, scheduleTrigger("n-2")))
	at := time.Now().UTC().Truncate(time.Second)
	first := refusedRec(FireReasonOwnerUnknown, at)
	require.NoError(t, b.RecordTriggerFire(context.Background(), "n-2", first, nil))
	require.NoError(t, b.RecordTriggerFire(context.Background(), "n-2", refusedRec(FireReasonNoPinnedVersion, at.Add(time.Second)), nil))
	got, err := a.GetTrigger(ctx, "n-2")
	require.NoError(t, err)
	require.Equal(t, FireReasonNoPinnedVersion, got.LastFire.Reason)

	a.mutex.Lock()
	a.mirrorFireRecordLocked(context.Background(), "n-2", &Trigger{LastFire: &first}, false)
	a.mutex.Unlock()
	got, err = a.GetTrigger(ctx, "n-2")
	require.NoError(t, err)
	assert.Equal(t, FireReasonNoPinnedVersion, got.LastFire.Reason)
}

// TestFireRecord_UnreadablePayloadKeepsTheCopy: a stored payload that does not decode,
// with updated_at unchanged, leaves this node's copy as it is.
func TestFireRecord_UnreadablePayloadKeepsTheCopy(t *testing.T) {
	a, _, _, store, _ := twoNodesWithStores(t, time.Hour)
	ctx := contextWithTenantAndPrincipal("tenant-a", "alice")
	require.NoError(t, a.CreateTrigger(ctx, scheduleTrigger("n-3")))
	require.NoError(t, a.RecordTriggerFire(context.Background(), "n-3", refusedRec(FireReasonOwnerUnknown, time.Now().UTC()), nil))
	record := storedRecordOf(t, store, "n-3")
	updater, ok := store.(business.TriggerStateUpdater)
	require.True(t, ok)
	written, err := updater.UpdateTriggerState(context.Background(), record.ID, business.TriggerVersion{UpdatedAt: record.UpdatedAt}, record.Status, []byte(`{`), time.Time{})
	require.NoError(t, err)
	require.True(t, written)

	got, err := a.GetTrigger(ctx, "n-3")
	require.NoError(t, err)
	assert.Equal(t, TriggerStatusActive, got.Status)
	require.NotNil(t, got.LastFire)
	assert.Equal(t, FireReasonOwnerUnknown, got.LastFire.Reason)
}
