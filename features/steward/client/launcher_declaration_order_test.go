// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
// The launcher declaration a placement checks is the one of the newest
// accepted config sync, from the moment it is accepted.
package client

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/modules"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
)

// declarationOrderFixture is a serialization fixture whose controller holds
// every launcher download until release is called, with a second gated
// module, "gated-b".
type declarationOrderFixture struct {
	serializationFixture
	release func()
	modB    *gatedMonitorModule
}

func newDeclarationOrderFixture(t *testing.T) declarationOrderFixture {
	t.Helper()
	lf, release := heldLauncherFixture(t, launcherAuthenticatedRoute)
	f := newSerializationFixtureOn(t, lf)
	modB := newGatedMonitorModule()
	t.Cleanup(modB.open)
	f.c.mu.Lock()
	f.c.configExecutor = newExecutorWithModules(t, map[string]modules.Module{"gated": f.mod, "gated-b": modB})
	f.c.mu.Unlock()
	return declarationOrderFixture{serializationFixture: f, release: release, modB: modB}
}

// declarePull is a config declaring launcher placeVersion with resources.
func (f declarationOrderFixture) declarePull(t *testing.T, version string, resources []*controllerpb.ResourceConfig) *scriptedPull {
	t.Helper()
	return f.configPull(t, version, &controllerpb.StewardSettings{
		Id: f.c.stewardID, DesiredLauncherVersion: placeVersion,
	}, resources)
}

// haltPull is a config with resources and no launcher declaration.
func (f declarationOrderFixture) haltPull(t *testing.T, resources []*controllerpb.ResourceConfig) *scriptedPull {
	t.Helper()
	return f.configPull(t, "v-halt", &controllerpb.StewardSettings{Id: f.c.stewardID}, resources)
}

// TestSyncConfigNow_HaltStopsAHeldDownloadWhileItsApplyRuns: a config halting
// the launcher whose resources take long to apply stops a placement whose
// download completes during that apply: nothing is placed, no guard starts.
func TestSyncConfigNow_HaltStopsAHeldDownloadWhileItsApplyRuns(t *testing.T) {
	f := newDeclarationOrderFixture(t)
	f.script(f.declarePull(t, "v-declare", nil), f.haltPull(t, gatedResources(t)))
	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync-declare", nil))
	waitForRequest(t, f.launcherFixture, launcherAuthenticatedRoute)

	halted := f.syncAsync("sync-halt")
	awaitClosed(t, f.mod.enteredCh(), "the halt's apply reaching its first resource")
	f.release()
	f.waitLauncherConvergence(t)

	f.assertNoLauncherChange(t)
	f.mod.open()
	require.NoError(t, awaitResult(t, halted, "the halt"))
	assertPlacementNone(t, f.c)
}

// TestSyncConfigNow_RemovalQueuedBehindAnApplyStopsAHeldDownload: a "no
// configuration" answer waiting for an apply in progress stops a placement
// whose download completes during that wait, and the apply it waited for
// starts no placement of its own.
func TestSyncConfigNow_RemovalQueuedBehindAnApplyStopsAHeldDownload(t *testing.T) {
	f := newDeclarationOrderFixture(t)
	f.script(f.declarePull(t, "v-declare", nil), f.declarePull(t, "v-resources", gatedResources(t)), noConfigurationPull())
	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync-declare", nil))
	waitForRequest(t, f.launcherFixture, launcherAuthenticatedRoute)
	queued := f.c.awaitConfigApplyWait()

	applying := f.syncAsync("sync-resources")
	awaitClosed(t, f.mod.enteredCh(), "the apply reaching its first resource")
	removed := f.syncAsync("sync-removal")
	awaitClosed(t, queued, "the removal waiting for the apply")
	f.release()
	f.waitLauncherConvergence(t)
	f.assertNoLauncherChange(t)

	f.mod.open()
	require.NoError(t, awaitResult(t, applying, "the apply"))
	require.NoError(t, awaitResult(t, removed, "the removal"))
	f.waitLauncherConvergence(t)
	assert.Len(t, f.launcherRequests(), 1, "only the first placement downloaded")
	f.assertNoLauncherChange(t)
	assertPlacementNone(t, f.c)
}

// TestTriggerConvergence_TickOfTheStoredConfigKeepsANewerHalt: a convergence
// tick applying the stored config while a newer config halting the launcher
// waits for it does not restore the stored config's launcher declaration.
func TestTriggerConvergence_TickOfTheStoredConfigKeepsANewerHalt(t *testing.T) {
	f := newDeclarationOrderFixture(t)
	stored, err := yaml.Marshal(stewardconfig.StewardConfig{
		Steward: stewardconfig.StewardSettings{Upgrade: stewardconfig.UpgradeConfig{DesiredLauncherVersion: placeVersion}},
		Resources: []stewardconfig.ResourceConfig{
			{Name: "res-a", Module: "gated", Config: map[string]interface{}{"state": "present"}},
		},
	})
	require.NoError(t, err)
	f.c.lastConfigMu.Lock()
	f.c.lastConfigYAML, f.c.lastConfigVersion = stored, "v-stored"
	f.c.lastConfigMu.Unlock()
	f.script(f.haltPull(t, gatedResourcesOf(t, "gated-b")))
	queued := f.c.awaitConfigApplyWait()

	ticked := make(chan error, 1)
	go func() { ticked <- f.c.TriggerConvergence(context.Background()) }()
	awaitClosed(t, f.mod.enteredCh(), "the tick's apply reaching its resource")
	halted := f.syncAsync("sync-halt")
	awaitClosed(t, queued, "the halt waiting for the tick")
	f.mod.open()
	require.NoError(t, awaitResult(t, ticked, "the convergence tick"))
	assert.Equal(t, placementReport{"", "none", ""}, f.report(), "the tick does not restore the halted declaration")

	f.modB.open()
	require.NoError(t, awaitResult(t, halted, "the halt"))
	f.waitLauncherConvergence(t)
	assert.Empty(t, f.launcherRequests(), "no launcher is downloaded")
	f.assertNoLauncherChange(t)
}

// TestSyncConfigNow_HaltDuringItsApplyCancelsASettleWaitingPlacement: a
// placement waiting for the steward to settle is cancelled by a config halting
// the launcher whose apply is still running when the steward settles.
func TestSyncConfigNow_HaltDuringItsApplyCancelsASettleWaitingPlacement(t *testing.T) {
	f := newDeclarationOrderFixture(t)
	f.release()
	waits, fire := f.holdSettleWait(t)
	f.script(f.declarePull(t, "v-declare", nil), f.haltPull(t, gatedResources(t)))
	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync-declare", nil))
	awaitSettleWait(t, waits)

	halted := f.syncAsync("sync-halt")
	awaitClosed(t, f.mod.enteredCh(), "the halt's apply reaching its first resource")
	fire()
	f.waitLauncherConvergence(t)
	assert.Empty(t, f.launcherRequests(), "the halted declaration is not fetched")
	f.assertNoLauncherChange(t)

	f.mod.open()
	require.NoError(t, awaitResult(t, halted, "the halt"))
	assertPlacementNone(t, f.c)
}
