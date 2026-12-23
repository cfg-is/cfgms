// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package dispatcher

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/run"
	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
)

// Epic #6900: a person's signed run of a library script is its own queue entry.
// While an earlier run of the same script, parameters and person still waits for a
// locked steward with no signature or an expired one, a new signed run is queued
// beside it, not dropped as its duplicate, and it is the run the steward is sent.

// queueBehindEarlierRun starts earlier (nil: an unsigned run) and then a validly
// signed run of the same script version, parameters and person for a locked
// steward that has not been dispatched to in between, and returns both run IDs.
func queueBehindEarlierRun(t *testing.T, h *lockdownHarness, earlier *script.PersonRunSignature) (string, string) {
	t.Helper()
	h.connectDeclared(t, "locked-1", controlplaneTypes.FeatureLockedLibraryRun)
	h.pred.lock("locked-1")
	pin := h.libraryPin(t, "tenant-a", "lib-script")
	params := map[string]string{"zone": "eu"}
	old := h.startSignedRunPinned(t, "locked-1", pin, earlier, params)
	fresh := signedRun("locked-1")
	fresh.Nonce = "nonce-fresh"
	return old, h.startSignedRunPinned(t, "locked-1", pin, fresh, params)
}

// dispatchBoth runs device's queue to the end as heartbeats and completions do: it
// dispatches until one run is sent, completes that run on the steward, and waits
// until the queue is empty. The queue hands entries out in no fixed order, so the
// earlier entry may be refused before the sent run or, once it completes, after
// it. It returns the sent command's params.
func dispatchBoth(t *testing.T, h *lockdownHarness, device string) map[string]interface{} {
	t.Helper()
	for i := 0; i < 5 && h.cp.sentCount() == 0; i++ {
		h.d.dispatchForDevice(context.Background(), device)
	}
	require.Equal(t, 1, h.cp.sentCount(), "one run is sent")
	sent := h.cp.lastSent().Command.Params
	execID, ok := sent["execution_id"].(string)
	require.True(t, ok)
	h.completeAction(t, device, execID, map[string]interface{}{"exit_code": 0, "stdout": "ok"})
	h.requireLockReleased(t, device, "the sent run's completion frees the device")
	// The completion dispatches the device's next entry in the background.
	require.Eventually(t, func() bool { return len(h.q.PeekForDevice(device)) == 0 }, 2*time.Second, 5*time.Millisecond,
		"every entry is sent or ended")
	h.requireLockReleased(t, device, "the refused entry frees the device")
	require.Equal(t, 1, h.cp.sentCount(), "nothing else is sent")
	return sent
}

func TestDispatcher_PersonRun_FreshSignedRunIsSentBesideAnExpiredQueuedOne(t *testing.T) {
	h := newLockdownHarness(t, true)
	expired := signedRun("locked-1")
	expired.ExpiresAt = time.Now().Add(-time.Second).UTC()
	oldRun, freshRun := queueBehindEarlierRun(t, h, expired)
	require.Len(t, h.q.PeekForDevice("locked-1"), 2, "the fresh signed run is queued beside the expired one")

	sent := dispatchBoth(t, h, "locked-1")

	assert.Equal(t, "nonce-fresh", sent["nonce"], "the fresh signed run is what the steward is sent")
	assert.Equal(t, run.JobStatusCompleted, h.onlyJob(t, freshRun).Status)
	old := h.onlyJob(t, oldRun)
	assert.Equal(t, run.JobStatusFailed, old.Status)
	assert.Equal(t, run.ResultCodeLockedRunUnsigned, old.ResultCode)
	assert.Equal(t, run.LockedRunSignatureExpiredDetail, run.JobResultDetail(old))
}

func TestDispatcher_PersonRun_FreshSignedRunIsSentBesideAnUnsignedQueuedOne(t *testing.T) {
	h := newLockdownHarness(t, true)
	oldRun, freshRun := queueBehindEarlierRun(t, h, nil)
	require.Len(t, h.q.PeekForDevice("locked-1"), 2, "the signed run is queued beside the unsigned one")

	sent := dispatchBoth(t, h, "locked-1")

	assert.Equal(t, "nonce-fresh", sent["nonce"], "the fresh signed run is what the steward is sent")
	assert.Equal(t, run.JobStatusCompleted, h.onlyJob(t, freshRun).Status)
	old := h.onlyJob(t, oldRun)
	assert.Equal(t, run.JobStatusFailed, old.Status)
	assert.Equal(t, run.ResultCodeLockedRunUnsigned, old.ResultCode)
}

// Two unsigned runs of the same script, parameters and person still de-duplicate:
// the second run's job ends cancelled "deduplicated" and only the first is queued.
func TestDispatcher_PersonRun_UnsignedRepeatStillDeduplicates(t *testing.T) {
	h := newLockdownHarness(t, true)
	pin := h.libraryPin(t, "tenant-a", "lib-script")
	params := map[string]string{"zone": "eu"}
	first := h.startSignedRunPinned(t, "locked-1", pin, nil, params)
	second := h.startSignedRunPinned(t, "locked-1", pin, nil, params)

	queued := h.q.PeekForDevice("locked-1")
	require.Len(t, queued, 1)
	assert.Equal(t, h.onlyJob(t, first).ExecutionID, queued[0].ExecutionID)
	dup := h.onlyJob(t, second)
	assert.Equal(t, run.JobStatusCancelled, dup.Status)
	assert.Equal(t, run.ResultCodeDeduplicated, dup.ResultCode)
}
