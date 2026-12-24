// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
// Tests that a steward places a declared launcher only after it has run past
// the launcher's startup window, so the guard's service restart is not taken
// for a failed startup of a steward version that has just started.
package client

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
)

// startedAgo makes the fixture steward one whose process started ranFor ago.
func (f launcherFixture) startedAgo(ranFor time.Duration) {
	f.c.launcherConverge.mu.Lock()
	f.c.launcherConverge.processStart = time.Now().Add(-ranFor)
	f.c.launcherConverge.mu.Unlock()
}

// holdSettleWait makes the fixture steward one that has just started and
// holds the config-apply path's wait for the steward to settle: each wait it
// starts sends its duration on waits, and fire makes the steward settled and
// ends every wait.
func (f launcherFixture) holdSettleWait(t *testing.T) (waits <-chan time.Duration, fire func()) {
	t.Helper()
	f.startedAgo(0)
	waitCh := make(chan time.Duration, 8)
	fireCh := make(chan time.Time)
	f.c.launcherConverge.mu.Lock()
	f.c.launcherConverge.settleAfter = func(d time.Duration) <-chan time.Time {
		waitCh <- d
		return fireCh
	}
	f.c.launcherConverge.mu.Unlock()
	return waitCh, func() {
		f.startedAgo(LauncherPlacementSettle)
		close(fireCh)
	}
}

// startAcceptedLauncherConvergence is what the config-apply path does for a
// newly accepted config fetch declaring launcher desired: it observes the
// declaration and starts the convergence run for it.
func (f launcherFixture) startAcceptedLauncherConvergence(desired string) {
	newer := f.c.launcherConverge.observeFetched(f.c.configFetchSeq.Add(1), desired, false)
	f.c.startLauncherConvergence(newer, desired, false)
}

// awaitSettleWait returns the duration of the next settle wait the
// config-apply path starts, bounded.
func awaitSettleWait(t *testing.T, waits <-chan time.Duration) time.Duration {
	t.Helper()
	select {
	case d := <-waits:
		return d
	case <-time.After(30 * time.Second):
		t.Fatal("the config-apply launcher convergence never waited for the steward to settle")
		return 0
	}
}

func TestLauncherPlacementSettle_IsPastTheLauncherStartupWindow(t *testing.T) {
	assert.Greater(t, LauncherPlacementSettle, launcherupdate.DefaultStartupWindow,
		"a guard restart after the settle time is a clean shutdown to the launcher")
}

// TestTriggerLauncherConvergence_NotPlacedBeforeTheStewardSettles: on the
// convergence tick a steward that has not yet run past the launcher's startup
// window (plus the margin) returns at once without fetching or placing, and
// the next tick after it settled places the launcher.
func TestTriggerLauncherConvergence_NotPlacedBeforeTheStewardSettles(t *testing.T) {
	cases := []struct {
		name   string
		ranFor time.Duration
	}{
		{"just started", 0},
		{"inside the startup window", launcherupdate.DefaultStartupWindow / 2},
		{"past the startup window, inside the margin", launcherupdate.DefaultStartupWindow + time.Second},
		{"one second before the settle time", LauncherPlacementSettle - time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := validLauncherFixture(t)
			waits, _ := f.holdSettleWait(t)
			f.startedAgo(tc.ranFor)

			returned := make(chan struct{})
			go func() {
				defer close(returned)
				f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
			}()
			select {
			case <-returned:
			case <-time.After(30 * time.Second):
				t.Fatal("the convergence tick waited for the steward to settle")
			}
			assert.Empty(t, waits, "the tick path never waits")
			assert.Empty(t, f.rec.seen(), "nothing is downloaded before the steward settles")
			f.assertNoLauncherChange(t)
			assert.False(t, f.c.launcherConverge.running.Load(), "the in-flight flag is not held")

			f.startedAgo(LauncherPlacementSettle)
			f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
			f.assertLauncherPlaced(t, placeVersion)
		})
	}
}

// TestSyncConfigNow_LauncherPlacedOnceTheStewardSettles: a config that
// arrives on a steward that has just started is applied at once; its launcher
// convergence waits until the steward has run past the settle time and then
// places the launcher without waiting for a convergence tick.
func TestSyncConfigNow_LauncherPlacedOnceTheStewardSettles(t *testing.T) {
	f := validLauncherFixture(t)
	waits, fire := f.holdSettleWait(t)
	f.deliverLauncherConfig(t, placeVersion, false)

	require.NoError(t, f.c.syncConfigNow(context.Background(), "on-connect", nil))
	d := awaitSettleWait(t, waits)
	assert.Positive(t, d)
	assert.LessOrEqual(t, d, LauncherPlacementSettle, "the wait ends at the settle time")
	assert.Empty(t, f.rec.seen(), "nothing is downloaded while the steward settles")
	f.assertNoLauncherChange(t)

	fire()
	f.waitLauncherConvergence(t)
	f.assertLauncherPlaced(t, placeVersion)
}

// TestSyncConfigNow_LauncherSettleWaitEndsWithTheClient: a disconnect while
// the config-apply path waits for the steward to settle ends the wait and
// nothing is fetched or placed.
func TestSyncConfigNow_LauncherSettleWaitEndsWithTheClient(t *testing.T) {
	f := validLauncherFixture(t)
	waits, _ := f.holdSettleWait(t)
	f.deliverLauncherConfig(t, placeVersion, false)

	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync_config", nil))
	awaitSettleWait(t, waits)

	close(f.c.convergenceStop) // what Disconnect closes
	f.waitLauncherConvergence(t)
	assert.Empty(t, f.rec.seen())
	f.assertNoLauncherChange(t)
}

// TestStartLauncherConvergence_SupersededDeclarationAfterTheSettleWait: a
// config-apply convergence that waited acts only if no later one was started
// and its declaration is still the latest one; the latest declaration decides.
func TestStartLauncherConvergence_SupersededDeclarationAfterTheSettleWait(t *testing.T) {
	t.Run("halted during the wait", func(t *testing.T) {
		f := validLauncherFixture(t)
		waits, fire := f.holdSettleWait(t)
		f.startAcceptedLauncherConvergence(placeVersion)
		awaitSettleWait(t, waits)

		f.startAcceptedLauncherConvergence("") // the rollout is halted

		fire()
		f.waitLauncherConvergence(t)
		assert.Empty(t, f.rec.seen(), "a halted declaration is not fetched after the wait")
		f.assertNoLauncherChange(t)
	})
	t.Run("declared again during the wait", func(t *testing.T) {
		f := validLauncherFixture(t)
		waits, fire := f.holdSettleWait(t)
		f.startAcceptedLauncherConvergence(placeVersion)
		awaitSettleWait(t, waits)
		f.startAcceptedLauncherConvergence(placeVersion)
		awaitSettleWait(t, waits)

		fire()
		f.waitLauncherConvergence(t)
		require.Len(t, f.launcherRequests(), 1, "only the latest started run fetches")
		f.assertLauncherPlaced(t, placeVersion)
	})
}

// TestStartLauncherConvergence_StewardBinaryUpgradeRecheckedAfterTheSettleWait:
// a steward binary upgrade that started while the config-apply path waited
// keeps the launcher from being placed; the next tick after it ends places it.
func TestStartLauncherConvergence_StewardBinaryUpgradeRecheckedAfterTheSettleWait(t *testing.T) {
	f := validLauncherFixture(t)
	waits, fire := f.holdSettleWait(t)
	f.startAcceptedLauncherConvergence(placeVersion)
	awaitSettleWait(t, waits)

	upgradeDone := f.c.stewardBinaryUpgradeStarted()
	fire()
	f.waitLauncherConvergence(t)
	assert.Empty(t, f.rec.seen())
	f.assertNoLauncherChange(t)

	upgradeDone()
	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	f.assertLauncherPlaced(t, placeVersion)
}
