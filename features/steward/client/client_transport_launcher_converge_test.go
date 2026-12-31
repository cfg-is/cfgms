// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
// Tests for launcher convergence on a declared version (ADR-013 Amendment 1,
// points 3 to 5).
package client

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/execution"
	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/version"
)

// assertLauncherPlaced proves a placement of v happened: pending.json names v
// and one guard was started.
func (f launcherFixture) assertLauncherPlaced(t *testing.T, v string) {
	t.Helper()
	pending, err := launcherupdate.ReadPending(f.paths)
	require.NoError(t, err)
	require.NotNil(t, pending, "a placed launcher leaves pending.json for its guard")
	assert.Equal(t, v, pending.Version)
	assert.Len(t, f.spawner.spawned(), 1, "one guard is started")
	f.assertNoDownloadLeft(t)
}

func TestLauncherRolledBack(t *testing.T) {
	cases := []struct {
		name string
		last *launcherupdate.Result
		want bool
	}{
		{"no change ever ended", nil, false},
		{"desired version rolled back", &launcherupdate.Result{Version: "v1.1.0", State: launcherupdate.StateRolledBack}, true},
		{"another version rolled back", &launcherupdate.Result{Version: "v1.0.5", State: launcherupdate.StateRolledBack}, false},
		{"desired version committed", &launcherupdate.Result{Version: "v1.1.0", State: launcherupdate.StateCommitted}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, launcherRolledBack(tc.last, "v1.1.0"))
		})
	}
}

func TestLauncherConvergeState_WarnOncePerValue(t *testing.T) {
	var s launcherConvergeState
	assert.True(t, s.warnOnce(launcherWarnRolledBack, "v1.1.0"))
	assert.False(t, s.warnOnce(launcherWarnRolledBack, "v1.1.0"), "the same value is warned once")
	assert.True(t, s.warnOnce(launcherWarnInvalid, "v1.1.0"), "kinds are tracked apart")
	assert.True(t, s.warnOnce(launcherWarnRolledBack, "v1.2.0"), "a new value is warned")
}

func TestTriggerLauncherConvergence_PlacesNewerDeclaredVersion(t *testing.T) {
	f := validLauncherFixture(t)

	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)

	seen := f.rec.seen()
	require.Len(t, seen, 1)
	assert.Equal(t, launcherAuthenticatedRoute+"/"+placeVersion+"/"+runtime.GOOS+"/"+runtime.GOARCH, seen[0].path)
	f.assertLauncherPlaced(t, placeVersion)
}

func TestTriggerLauncherConvergence_NothingToDo(t *testing.T) {
	cases := []struct {
		name    string
		desired string
		setup   func(t *testing.T, f launcherFixture)
	}{
		{name: "no declared version", desired: ""},
		{name: "invalid version latest", desired: "latest"},
		{name: "invalid version without v", desired: "1.1.0"},
		{name: "invalid version with a path", desired: "../v1.1.0"},
		{
			name: "running launcher is the declared version", desired: placeVersion,
			setup: func(t *testing.T, _ launcherFixture) { t.Setenv(version.EnvLauncherVersion, placeVersion) },
		},
		{
			name: "steward is not launcher-managed", desired: placeVersion,
			setup: func(_ *testing.T, f launcherFixture) {
				f.c.mu.Lock()
				f.c.launcherManaged = false
				f.c.mu.Unlock()
			},
		},
		{
			name: "older than running without authorization", desired: placeVersion,
			setup: func(t *testing.T, _ launcherFixture) { t.Setenv(version.EnvLauncherVersion, "v2.0.0") },
		},
		{
			name: "another convergence call is running", desired: placeVersion,
			setup: func(_ *testing.T, f launcherFixture) { f.c.launcherConverge.running.Store(true) },
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := validLauncherFixture(t)
			if tc.setup != nil {
				tc.setup(t, f)
			}
			f.c.triggerLauncherConvergence(context.Background(), tc.desired, false)
			assert.Empty(t, f.rec.seen(), "nothing may be downloaded")
			f.assertNoLauncherChange(t)
		})
	}
}

func TestTriggerLauncherConvergence_OlderPlacedWithAuthorization(t *testing.T) {
	f := validLauncherFixture(t)
	t.Setenv(version.EnvLauncherVersion, "v2.0.0")

	f.c.triggerLauncherConvergence(context.Background(), placeVersion, true)

	f.assertLauncherPlaced(t, placeVersion)
	pending, err := launcherupdate.ReadPending(f.paths)
	require.NoError(t, err)
	assert.Equal(t, "v2.0.0", pending.PreviousVersion)
}

func TestTriggerLauncherConvergence_LocalAllowDowngradeDoesNotAuthorize(t *testing.T) {
	f := validLauncherFixture(t)
	t.Setenv(version.EnvLauncherVersion, "v2.0.0")
	f.c.mu.Lock()
	f.c.upgradeAllowDowngrade = true // the steward binary's local allow_downgrade
	f.c.mu.Unlock()

	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)

	assert.Empty(t, f.rec.seen())
	f.assertNoLauncherChange(t)
}

func TestTriggerLauncherConvergence_ChangePendingIsLeftToTheGuard(t *testing.T) {
	f := validLauncherFixture(t)
	inFlight := launcherupdate.Pending{Version: "v1.0.5", SHA256: computeSHA256(f.oldBytes), PreviousSHA256: computeSHA256(f.oldBytes)}
	require.NoError(t, launcherupdate.WritePending(f.paths, inFlight))

	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)

	assert.Empty(t, f.rec.seen(), "nothing is downloaded while a change is pending")
	assert.Empty(t, f.spawner.spawned())
	pending, err := launcherupdate.ReadPending(f.paths)
	require.NoError(t, err)
	assert.Equal(t, inFlight.Version, pending.Version, "the pending change is untouched")
	assert.NoFileExists(t, f.paths.PreviousPath())
}

func TestTriggerLauncherConvergence_RolledBackVersionNotRetried(t *testing.T) {
	f := validLauncherFixture(t)
	require.NoError(t, launcherupdate.WriteResult(f.paths, launcherupdate.Result{
		Version: placeVersion, State: launcherupdate.StateRolledBack, Reason: "launcher did not commit",
	}))

	for i := 0; i < 3; i++ { // several ticks
		f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	}

	assert.Empty(t, f.rec.seen(), "a rolled-back version is not fetched again")
	assert.Empty(t, f.spawner.spawned())
	assert.NoFileExists(t, f.paths.PendingPath())
}

func TestTriggerLauncherConvergence_AnotherVersionAfterARollbackIsPlaced(t *testing.T) {
	const nextVersion = "v1.2.0"
	s := newLauncherSigner(t)
	content := []byte("candidate launcher v1.2.0")
	sig := s.signLauncher(t, computeSHA256(content), nextVersion, runtime.GOOS, runtime.GOARCH)
	f := newLauncherFixture(t, selfFetchServerConfig{content: content, signature: sig}, s.store)
	require.NoError(t, launcherupdate.WriteResult(f.paths, launcherupdate.Result{
		Version: placeVersion, State: launcherupdate.StateRolledBack,
	}))

	f.c.triggerLauncherConvergence(context.Background(), nextVersion, false)

	f.assertLauncherPlaced(t, nextVersion)
}

func TestTriggerLauncherConvergence_FailureIsRetriedOnTheNextTick(t *testing.T) {
	s := newLauncherSigner(t)
	f := newLauncherFixture(t, selfFetchServerConfig{
		routeStatus: map[string]int{launcherAuthenticatedRoute: http.StatusForbidden},
	}, s.store)

	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	first := len(f.rec.seen())
	require.NotZero(t, first)
	f.assertNoLauncherChange(t)

	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	assert.Greater(t, len(f.rec.seen()), first, "the next tick tries the download again")
	f.assertNoLauncherChange(t)
	assert.False(t, f.c.launcherConverge.running.Load(), "the in-flight flag is released")
}

func TestTriggerLauncherConvergence_ConcurrentCallsDownloadOnce(t *testing.T) {
	f, release := heldLauncherFixture(t, launcherAuthenticatedRoute)

	first := make(chan struct{})
	go func() {
		defer close(first)
		f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	}()
	// The first call is inside its download, held by the controller.
	waitForRequest(t, f, launcherAuthenticatedRoute)

	var wg sync.WaitGroup
	for i := 0; i < 7; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
		}()
	}
	others := make(chan struct{})
	go func() { wg.Wait(); close(others) }()
	select { // every other call returns while the first still downloads
	case <-others:
	case <-time.After(30 * time.Second):
		release()
		t.Fatal("concurrent launcher convergence calls waited for the running one instead of skipping")
	}
	assert.Len(t, f.rec.seen(), 1, "no second download while the first runs")

	release()
	<-first
	assert.Len(t, f.rec.seen(), 1, "one download, whatever the number of concurrent triggers")
	f.assertLauncherPlaced(t, placeVersion)
}

// TestTriggerConvergence_PlacesDeclaredLauncher proves the convergence tick
// acts on the declared launcher version held in the last received config.
func TestTriggerConvergence_PlacesDeclaredLauncher(t *testing.T) {
	f := validLauncherFixture(t)
	exec, err := execution.NewExecutor(&execution.ExecutorConfig{Logger: newTestLogger(t)})
	require.NoError(t, err)
	cfgYAML, err := yaml.Marshal(stewardconfig.StewardConfig{Steward: stewardconfig.StewardSettings{
		Upgrade: stewardconfig.UpgradeConfig{DesiredLauncherVersion: placeVersion},
	}})
	require.NoError(t, err)
	f.c.mu.Lock()
	f.c.configExecutor = exec
	f.c.mu.Unlock()
	f.c.lastConfigYAML = cfgYAML
	f.c.lastConfigVersion = "v1"

	require.NoError(t, f.c.TriggerConvergence(context.Background()))

	f.assertLauncherPlaced(t, placeVersion)
}

// TestSyncConfigNow_DeliveredLauncherDeclarationReachesPlacement drives a
// signed config through the real delivery path (signature check, FromProto)
// and proves desired_launcher_version and allow_launcher_downgrade both reach
// the placement: a declared rollback is placed only when the delivered config
// authorizes it, and the config apply succeeds either way.
func TestSyncConfigNow_DeliveredLauncherDeclarationReachesPlacement(t *testing.T) {
	for _, allow := range []bool{false, true} {
		name := "rollback not authorized"
		if allow {
			name = "rollback authorized"
		}
		t.Run(name, func(t *testing.T) {
			f := validLauncherFixture(t)
			t.Setenv(version.EnvLauncherVersion, "v2.0.0")
			f.deliverLauncherConfig(t, placeVersion, allow)

			require.NoError(t, f.c.syncConfigNow(context.Background(), "on-connect", nil),
				"the config apply never fails because of the launcher")
			f.waitLauncherConvergence(t)

			if !allow {
				assert.Empty(t, f.rec.seen(), "an unauthorized rollback is not downloaded")
				f.assertNoLauncherChange(t)
				return
			}
			f.assertLauncherPlaced(t, placeVersion)
			pending, err := launcherupdate.ReadPending(f.paths)
			require.NoError(t, err)
			assert.Equal(t, "v2.0.0", pending.PreviousVersion)
		})
	}
}

// TestSyncConfigNow_DoesNotWaitForTheLauncherDownload: a sync_config returns
// while the launcher download it started is still held by the controller; the
// launcher is placed once the download completes.
func TestSyncConfigNow_DoesNotWaitForTheLauncherDownload(t *testing.T) {
	f, release := heldLauncherFixture(t, launcherAuthenticatedRoute)
	f.deliverLauncherConfig(t, placeVersion, false)

	synced := make(chan error, 1)
	go func() { synced <- f.c.syncConfigNow(context.Background(), "sync_config", nil) }()
	select {
	case err := <-synced:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		release()
		t.Fatal("syncConfigNow waited for the launcher download")
	}
	waitForRequest(t, f, launcherAuthenticatedRoute)

	release()
	f.waitLauncherConvergence(t)
	f.assertLauncherPlaced(t, placeVersion)
}

// TestSyncConfigNow_LauncherDownloadEndsWithTheClient: the asynchronous
// launcher convergence is bound to the client's lifecycle; a disconnect
// cancels a download in progress and nothing is placed.
func TestSyncConfigNow_LauncherDownloadEndsWithTheClient(t *testing.T) {
	f, _ := heldLauncherFixture(t, launcherAuthenticatedRoute)
	f.deliverLauncherConfig(t, placeVersion, false)

	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync_config", nil))
	waitForRequest(t, f, launcherAuthenticatedRoute)

	close(f.c.convergenceStop) // what Disconnect closes
	f.waitLauncherConvergence(t)
	f.assertNoLauncherChange(t)
}

// TestSyncConfigNow_HaltDuringTheLauncherDownloadPlacesNothing: a halt
// applied while the launcher download the previous config apply started is
// held by the controller ends that placement once the download completes:
// nothing is placed, no guard starts, no failure is recorded and the
// heartbeat reports the placement state "none".
func TestSyncConfigNow_HaltDuringTheLauncherDownloadPlacesNothing(t *testing.T) {
	f, release := heldLauncherFixture(t, launcherAuthenticatedRoute)
	capLog := logging.NewCapturingLogger()
	f.c.logger = capLog
	f.deliverLauncherConfig(t, placeVersion, false)
	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync_config", nil))
	waitForRequest(t, f, launcherAuthenticatedRoute)

	f.deliverLauncherConfig(t, "", false)
	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync_config_halt", nil))
	release()
	f.waitLauncherConvergence(t)

	f.assertNoLauncherChange(t)
	assert.Equal(t, placementReport{"", "none", ""}, f.report())
	_, changed := capLog.FindDebug("The launcher declaration changed during the download; launcher convergence left to the latest one")
	assert.True(t, changed, "the ended placement is logged at debug level")
	_, failed := capLog.FindWarn("Launcher convergence: placement failed; retrying on the next convergence tick")
	assert.False(t, failed, "a changed declaration is not a placement failure")
}

// deliverLauncherConfig makes the fixture controller deliver a signed config
// declaring launcher v (through the real signature check and FromProto).
func (f launcherFixture) deliverLauncherConfig(t *testing.T, v string, allow bool) {
	t.Helper()
	deliverStewardSettings(t, f.c, &controllerpb.StewardSettings{
		Id:                     f.c.stewardID,
		DesiredLauncherVersion: v,
		AllowLauncherDowngrade: allow,
	})
}

// waitLauncherConvergence waits, bounded, until every launcher convergence
// the config-apply path started has ended.
func (f launcherFixture) waitLauncherConvergence(t *testing.T) {
	t.Helper()
	done := make(chan struct{})
	go func() { f.c.launcherConverge.async.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the launcher convergence started by the config apply did not end")
	}
}

// heldLauncherFixture serves a launcher signed for placeVersion and holds every
// request on heldRoute until the returned release func is called.
func heldLauncherFixture(t *testing.T, heldRoute string) (launcherFixture, func()) {
	t.Helper()
	return heldLauncherFixtureWith(t, heldRoute, nil)
}

// heldLauncherFixtureWith is heldLauncherFixture whose controller answers the
// routes of routeStatus with their status.
func heldLauncherFixtureWith(t *testing.T, heldRoute string, routeStatus map[string]int) (launcherFixture, func()) {
	t.Helper()
	s := newLauncherSigner(t)
	content := []byte("candidate launcher v1.1.0")
	sig := s.signLauncher(t, computeSHA256(content), placeVersion, runtime.GOOS, runtime.GOARCH)
	hold := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(hold) }) }
	f := newLauncherFixture(t, selfFetchServerConfig{
		content: content, signature: sig,
		routeHold:   map[string]chan struct{}{heldRoute: hold},
		routeStatus: routeStatus,
	}, s.store)
	// Runs before the server closes (cleanups run last-in first-out).
	t.Cleanup(release)
	return f, release
}

// launcherRequests returns the requests the controller saw on the launcher route.
func (f launcherFixture) launcherRequests() []selfFetchRequest {
	var out []selfFetchRequest
	for _, r := range f.rec.seen() {
		if strings.HasPrefix(r.path, launcherAuthenticatedRoute+"/") {
			out = append(out, r)
		}
	}
	return out
}

// assertLauncherUntouched proves no launcher placement started: the fixed path
// holds the running launcher, nothing is under the launcher root and no guard
// started. (A steward-binary download may be in progress beside it.)
func (f launcherFixture) assertLauncherUntouched(t *testing.T) {
	t.Helper()
	assert.Empty(t, f.launcherRequests(), "no launcher may be downloaded")
	got, err := os.ReadFile(f.paths.LauncherPath)
	require.NoError(t, err)
	assert.Equal(t, f.oldBytes, got)
	_, err = os.Stat(f.paths.Dir())
	assert.True(t, errors.Is(err, os.ErrNotExist), "nothing may be written under the launcher root")
	assert.Empty(t, f.spawner.spawned())
}

func waitForRequest(t *testing.T, f launcherFixture, route string) {
	t.Helper()
	require.Eventually(t, func() bool {
		for _, r := range f.rec.seen() {
			if strings.HasPrefix(r.path, route+"/") {
				return true
			}
		}
		return false
	}, 30*time.Second, 10*time.Millisecond, "the controller never saw a request on %s", route)
}

func TestStewardBinaryUpgradeState_Nests(t *testing.T) {
	c := &TransportClient{}
	assert.False(t, c.stewardBinaryUpgradeBusy())
	outer := c.stewardBinaryUpgradeStarted()
	inner := c.stewardBinaryUpgradeStarted()
	inner()
	assert.True(t, c.stewardBinaryUpgradeBusy(), "the outer step is still in progress")
	outer()
	assert.False(t, c.stewardBinaryUpgradeBusy())
}

// TestTriggerLauncherConvergence_WaitsForInFlightSelfFetch: no launcher
// placement starts while a steward-binary self-fetch downloads; the next tick
// after it ends places the launcher.
func TestTriggerLauncherConvergence_WaitsForInFlightSelfFetch(t *testing.T) {
	f, release := heldLauncherFixture(t, stewardBinaryAuthenticatedRoute)

	selfFetchDone := make(chan error, 1)
	go func() { selfFetchDone <- f.c.selfFetchDesiredVersion(context.Background(), "v99.0.0") }()
	waitForRequest(t, f, stewardBinaryAuthenticatedRoute)

	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	f.assertLauncherUntouched(t)

	release()
	// The held route serves launcher-signed bytes, which the steward-binary
	// verification refuses: the self-fetch ends without a swap.
	require.Error(t, <-selfFetchDone)
	assert.False(t, f.c.stewardBinaryUpgradeBusy())

	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	f.assertLauncherPlaced(t, placeVersion)
}

// TestTriggerLauncherConvergence_WaitsForInFlightPushedBinary: the same through
// a signed push_steward_binary command dispatched by the real command handler.
func TestTriggerLauncherConvergence_WaitsForInFlightPushedBinary(t *testing.T) {
	const heldRoute = "/pushed-binary"
	f, release := heldLauncherFixture(t, heldRoute)
	_, signer, certPEM := newSigningCA(t)
	f.c.mu.Lock()
	f.c.signingCertPEMs = []string{certPEM}
	f.c.controlPlane = newEventCapture()
	f.c.mu.Unlock()

	handler, err := f.c.setupCommandHandler(context.Background(), f.c.stewardID)
	require.NoError(t, err)
	cmdValue := pushBinaryCommand(f, heldRoute)
	rawParams := cpTypes.InterfaceParamsToStringMap(cmdValue.Params)
	commandBytes, err := cpTypes.CommandSigningBytes(&cmdValue, rawParams)
	require.NoError(t, err)
	commandSignature, err := signer.Sign(commandBytes)
	require.NoError(t, err)
	require.NoError(t, handler.HandleCommand(context.Background(), &cpTypes.SignedCommand{Command: cmdValue, Signature: commandSignature}))
	waitForRequest(t, f, heldRoute)

	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	f.assertLauncherUntouched(t)

	release()
	handler.Wait() // the push fails verification: the served bytes are not the pushed hash
	assert.False(t, f.c.stewardBinaryUpgradeBusy())

	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	f.assertLauncherPlaced(t, placeVersion)
}

// TestTriggerConvergence_LauncherWaitsForTheRestartAfterABinarySwap: on a tick
// that swaps the steward binary, no launcher placement starts, neither during
// the swap nor after it; the swapped
// binary takes over at the scheduled restart, and the restarted steward places
// the launcher on a later tick.
func TestTriggerConvergence_LauncherWaitsForTheRestartAfterABinarySwap(t *testing.T) {
	const desiredVersion = "v99.0.0"
	f := validLauncherFixture(t)
	exec, err := execution.NewExecutor(&execution.ExecutorConfig{Logger: newTestLogger(t)})
	require.NoError(t, err)
	var swapped string
	f.c.mu.Lock()
	f.c.configExecutor = exec
	f.c.lastStagedVersion = desiredVersion
	f.c.lastStagedBinaryPath = filepath.Join(t.TempDir(), "staged-steward")
	f.c.launcherSwapFunc = func(ctx context.Context, _, ver, _ string) error {
		swapped = ver
		// A launcher convergence that runs while the swap is in flight (for
		// example from a config apply) must not start a placement either.
		f.c.triggerLauncherConvergence(ctx, placeVersion, false)
		return nil
	}
	f.c.mu.Unlock()
	f.c.lastConfigYAML = launcherCfgYAML(t, desiredVersion, placeVersion)
	f.c.lastConfigVersion = "v1"

	require.NoError(t, f.c.TriggerConvergence(context.Background()))

	assert.Equal(t, desiredVersion, swapped, "the steward binary swap ran on this tick")
	f.assertLauncherUntouched(t)
	assert.True(t, f.c.stewardBinaryUpgradeBusy(), "a restart is pending after the swap")
}

// TestTriggerConvergence_UnpublishedStewardVersionDoesNotStarveLauncher: a
// desired_version that differs from the running steward but is not published
// does not hold the launcher back.
func TestTriggerConvergence_UnpublishedStewardVersionDoesNotStarveLauncher(t *testing.T) {
	s := newLauncherSigner(t)
	content := []byte("candidate launcher v1.1.0")
	sig := s.signLauncher(t, computeSHA256(content), placeVersion, runtime.GOOS, runtime.GOARCH)
	f := newLauncherFixture(t, selfFetchServerConfig{
		content: content, signature: sig,
		routeStatus: map[string]int{
			stewardBinaryAuthenticatedRoute: http.StatusNotFound,
			stewardBinaryPublicRoute:        http.StatusNotFound,
		},
	}, s.store)
	exec, err := execution.NewExecutor(&execution.ExecutorConfig{Logger: newTestLogger(t)})
	require.NoError(t, err)
	f.c.mu.Lock()
	f.c.configExecutor = exec
	f.c.mu.Unlock()
	f.c.lastConfigYAML = launcherCfgYAML(t, "v99.0.0", placeVersion)
	f.c.lastConfigVersion = "v1"

	require.NoError(t, f.c.TriggerConvergence(context.Background()))

	assert.NotEmpty(t, f.rec.seen(), "the steward binary self-fetch was tried")
	require.Len(t, f.launcherRequests(), 1)
	f.assertLauncherPlaced(t, placeVersion)
}

func launcherCfgYAML(t *testing.T, desiredVersion, desiredLauncherVersion string) []byte {
	t.Helper()
	data, err := yaml.Marshal(stewardconfig.StewardConfig{Steward: stewardconfig.StewardSettings{
		Upgrade: stewardconfig.UpgradeConfig{DesiredVersion: desiredVersion, DesiredLauncherVersion: desiredLauncherVersion},
	}})
	require.NoError(t, err)
	return data
}

// commitLauncherAtFixedPath leaves the fixture as a committed change to v
// leaves a steward: the fixed path holds the candidate bytes and result.json records
// the commit with their SHA-256.
func (f launcherFixture) commitLauncherAtFixedPath(t *testing.T, v string) {
	t.Helper()
	require.NoError(t, os.WriteFile(f.paths.LauncherPath, f.newBytes, 0o755))
	require.NoError(t, launcherupdate.WriteResult(f.paths, launcherupdate.Result{
		Version: v, SHA256: computeSHA256(f.newBytes), State: launcherupdate.StateCommitted,
	}))
}

func TestLauncherAlreadyCommitted(t *testing.T) {
	dir := t.TempDir()
	p := launcherupdate.Paths{Root: dir, LauncherPath: filepath.Join(dir, "launcher")}
	require.NoError(t, os.WriteFile(p.LauncherPath, []byte("placed"), 0o600))
	sha := computeSHA256([]byte("placed"))
	cases := []struct {
		name string
		last *launcherupdate.Result
		want bool
	}{
		{"no result", nil, false},
		{"committed, same version and bytes", &launcherupdate.Result{Version: "v1.1.0", SHA256: sha, State: launcherupdate.StateCommitted}, true},
		{"committed, other bytes at the fixed path", &launcherupdate.Result{Version: "v1.1.0", SHA256: computeSHA256([]byte("other")), State: launcherupdate.StateCommitted}, false},
		{"committed, another version", &launcherupdate.Result{Version: "v1.0.5", SHA256: sha, State: launcherupdate.StateCommitted}, false},
		{"rolled back, same version and bytes", &launcherupdate.Result{Version: "v1.1.0", SHA256: sha, State: launcherupdate.StateRolledBack}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, launcherAlreadyCommitted(p, tc.last, "v1.1.0"))
		})
	}
}

// TestTriggerLauncherConvergence_CommittedLauncherIsNotPlacedAgain: a launcher
// whose change committed is not placed again on later ticks even when it
// reports another version or none, which would otherwise restart the service
// on every tick.
func TestTriggerLauncherConvergence_CommittedLauncherIsNotPlacedAgain(t *testing.T) {
	for _, running := range []string{"v1.0.0", ""} {
		t.Run("running "+running, func(t *testing.T) {
			f := validLauncherFixture(t)
			f.commitLauncherAtFixedPath(t, placeVersion)
			t.Setenv(version.EnvLauncherVersion, running)

			for i := 0; i < 3; i++ {
				f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
			}

			assert.Empty(t, f.rec.seen(), "a committed launcher is not downloaded again")
			assert.Empty(t, f.spawner.spawned())
			assert.NoFileExists(t, f.paths.PendingPath())
			got, err := os.ReadFile(f.paths.LauncherPath)
			require.NoError(t, err)
			assert.Equal(t, f.newBytes, got)
		})
	}
}

// TestTriggerLauncherConvergence_CommittedButReplacedIsPlacedAgain: when the
// fixed path no longer holds the committed bytes, the declared launcher is
// placed again.
func TestTriggerLauncherConvergence_CommittedButReplacedIsPlacedAgain(t *testing.T) {
	f := validLauncherFixture(t)
	require.NoError(t, launcherupdate.WriteResult(f.paths, launcherupdate.Result{
		Version: placeVersion, SHA256: computeSHA256(f.newBytes), State: launcherupdate.StateCommitted,
	}))
	// The fixed path still holds the old launcher (f.oldBytes).

	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)

	f.assertLauncherPlaced(t, placeVersion)
}

// pushBinaryCommand is a push_steward_binary command whose download is served
// by the fixture controller on route.
func pushBinaryCommand(f launcherFixture, route string) cpTypes.Command {
	return cpTypes.Command{
		ID:        "cmd-push-" + strings.Trim(route, "/"),
		Type:      cpTypes.CommandPushStewardBinary,
		StewardID: f.c.stewardID,
		TenantID:  "test-tenant",
		Timestamp: time.Now(),
		Params: map[string]interface{}{
			"version":          "v99.0.0",
			"download_url":     f.srv.URL + route + "/v99.0.0/" + runtime.GOOS + "/" + runtime.GOARCH,
			"sha256":           computeSHA256([]byte("pushed steward binary")),
			"platform":         runtime.GOOS,
			"arch":             runtime.GOARCH,
			"publisher":        "cfgms",
			"bundle_signature": "c2lnbmF0dXJl",
		},
	}
}

// requestsOn returns the requests the controller saw on route.
func (f launcherFixture) requestsOn(route string) []selfFetchRequest {
	var out []selfFetchRequest
	for _, r := range f.rec.seen() {
		if strings.HasPrefix(r.path, route+"/") {
			out = append(out, r)
		}
	}
	return out
}

// assertStewardBinaryUpgradeRefused proves that a self-fetch, a pushed binary
// and the convergence swap retry all refuse to start without a request or a
// swap, and leave no upgrade marked in progress.
func assertStewardBinaryUpgradeRefused(t *testing.T, f launcherFixture) {
	t.Helper()
	const pushRoute = "/pushed-binary"
	err := f.c.selfFetchDesiredVersion(context.Background(), "v99.0.0")
	require.ErrorIs(t, err, errLauncherChangeInProgress)
	assert.Empty(t, f.requestsOn(stewardBinaryAuthenticatedRoute))
	assert.Empty(t, f.requestsOn(stewardBinaryPublicRoute))

	cmd := pushBinaryCommand(f, pushRoute)
	err = f.c.runPushStewardBinary(context.Background(), &cmd)
	require.ErrorIs(t, err, errLauncherChangeInProgress)
	assert.Contains(t, err.Error(), "push_steward_binary")
	assert.Empty(t, f.requestsOn(pushRoute))

	swapped := false
	f.c.mu.Lock()
	f.c.lastStagedVersion = "v99.0.0"
	f.c.lastStagedBinaryPath = filepath.Join(t.TempDir(), "staged-steward")
	f.c.launcherSwapFunc = func(context.Context, string, string, string) error {
		swapped = true
		return nil
	}
	f.c.mu.Unlock()
	f.c.triggerVersionConvergence(context.Background(), "v99.0.0", false)
	assert.False(t, swapped, "the staged binary is not swapped while a launcher change is in progress")
	assert.False(t, f.c.stewardBinaryUpgradeBusy(), "a refused upgrade leaves nothing marked")
}

// TestStewardBinaryUpgrade_RefusedWhileALauncherPlacementRuns: while a
// launcher placement downloads, no steward binary upgrade starts.
func TestStewardBinaryUpgrade_RefusedWhileALauncherPlacementRuns(t *testing.T) {
	f, release := heldLauncherFixture(t, launcherAuthenticatedRoute)
	placed := make(chan error, 1)
	go func() { placed <- f.c.PlaceLauncher(context.Background(), placeVersion, false) }()
	waitForRequest(t, f, launcherAuthenticatedRoute)

	assertStewardBinaryUpgradeRefused(t, f)

	release()
	require.NoError(t, <-placed)
	f.assertLauncherPlaced(t, placeVersion)
}

// TestStewardBinaryUpgrade_RefusedWhileALauncherChangeIsPending: while
// pending.json records a launcher change (its guard will restart the service),
// no steward binary upgrade starts.
func TestStewardBinaryUpgrade_RefusedWhileALauncherChangeIsPending(t *testing.T) {
	f := validLauncherFixture(t)
	require.NoError(t, launcherupdate.WritePending(f.paths, launcherupdate.Pending{Version: placeVersion}))

	assertStewardBinaryUpgradeRefused(t, f)
}

// TestPlaceLauncher_RechecksStewardBinaryUpgradeBeforePlace: a steward binary
// upgrade step marked while the launcher downloads stops the placement before
// anything is written.
func TestPlaceLauncher_RechecksStewardBinaryUpgradeBeforePlace(t *testing.T) {
	f, release := heldLauncherFixture(t, launcherAuthenticatedRoute)
	placed := make(chan error, 1)
	go func() { placed <- f.c.PlaceLauncher(context.Background(), placeVersion, false) }()
	waitForRequest(t, f, launcherAuthenticatedRoute)

	done := f.c.stewardBinaryUpgradeStarted()
	release()
	require.ErrorIs(t, <-placed, errStewardBinaryUpgradeInProgress)
	f.assertNoLauncherChange(t)
	done()

	require.NoError(t, f.c.PlaceLauncher(context.Background(), placeVersion, false))
	f.assertLauncherPlaced(t, placeVersion)
}

// TestPlaceLauncher_RefusedWhileAStewardBinaryUpgradeRuns: PlaceLauncher
// itself refuses, before any download, while a steward binary upgrade runs.
func TestPlaceLauncher_RefusedWhileAStewardBinaryUpgradeRuns(t *testing.T) {
	f := validLauncherFixture(t)
	done := f.c.stewardBinaryUpgradeStarted()
	defer done()

	require.ErrorIs(t, f.c.PlaceLauncher(context.Background(), placeVersion, false), errStewardBinaryUpgradeInProgress)
	assert.Empty(t, f.rec.seen())
	f.assertNoLauncherChange(t)
}

func TestLauncherConvergeState_RollbackRetryReleasedAfterADeclarationChange(t *testing.T) {
	t.Run("only the rolled-back version declared", func(t *testing.T) {
		var s launcherConvergeState
		for i := 0; i < 3; i++ {
			s.observeDeclaration("v1.1.0")
		}
		assert.False(t, s.rollbackRetryReleased("v1.1.0"))
	})
	t.Run("halted, then declared again", func(t *testing.T) {
		var s launcherConvergeState
		s.observeDeclaration("v1.1.0")
		s.observeDeclaration("")
		s.observeDeclaration("v1.1.0")
		assert.True(t, s.rollbackRetryReleased("v1.1.0"))
	})
	t.Run("first declaration seen is another version", func(t *testing.T) {
		var s launcherConvergeState
		s.observeDeclaration("v1.2.0")
		s.observeDeclaration("v1.1.0")
		assert.True(t, s.rollbackRetryReleased("v1.1.0"))
	})
	t.Run("a placement consumes the release", func(t *testing.T) {
		var s launcherConvergeState
		s.observeDeclaration("")
		s.observeDeclaration("v1.1.0")
		s.placedDeclaration("v1.1.0")
		assert.False(t, s.rollbackRetryReleased("v1.1.0"))
	})
}

// TestTriggerLauncherConvergence_RolledBackVersionRetriedAfterAHalt: a version
// that rolled back stays blocked over ticks; once the declaration was halted
// (empty) and names that version again, it is placed again.
func TestTriggerLauncherConvergence_RolledBackVersionRetriedAfterAHalt(t *testing.T) {
	f := validLauncherFixture(t)
	require.NoError(t, launcherupdate.WriteResult(f.paths, launcherupdate.Result{
		Version: placeVersion, State: launcherupdate.StateRolledBack, Reason: "launcher did not commit",
	}))

	for i := 0; i < 3; i++ {
		f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	}
	assert.Empty(t, f.rec.seen(), "blocked while the declaration does not change")

	f.c.triggerLauncherConvergence(context.Background(), "", false) // halt
	assert.Empty(t, f.rec.seen())

	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false) // rolled out again
	f.assertLauncherPlaced(t, placeVersion)
}

// TestTriggerLauncherConvergence_UnreadableMarkerWarnsOnceAndStaysClosed: an
// unreadable pending.json or result.json stops launcher convergence on every
// tick (fail closed) but is logged at warn level once.
func TestTriggerLauncherConvergence_UnreadableMarkerWarnsOnceAndStaysClosed(t *testing.T) {
	cases := []struct {
		name    string
		marker  func(p launcherupdate.Paths) string
		warning string
	}{
		{"pending.json", launcherupdate.Paths.PendingPath, "cannot read the pending launcher change"},
		{"result.json", launcherupdate.Paths.ResultPath, "cannot read the last launcher change result"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := validLauncherFixture(t)
			// Create launchers/ the way the steward does, then corrupt the marker.
			require.NoError(t, launcherupdate.WriteResult(f.paths, launcherupdate.Result{Version: "v1.0.5", State: launcherupdate.StateCommitted}))
			require.NoError(t, os.WriteFile(tc.marker(f.paths), []byte("{not json"), 0o600))
			logs := logging.NewCapturingLogger()
			f.c.logger = logs

			for i := 0; i < 3; i++ {
				f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
			}

			assert.Empty(t, f.rec.seen(), "nothing is downloaded while a marker cannot be read")
			assert.Empty(t, f.spawner.spawned())
			warned := 0
			for _, m := range logs.WarnMessages {
				if strings.Contains(m, tc.warning) {
					warned++
				}
			}
			assert.Equal(t, 1, warned, "the unreadable marker is warned about once")
		})
	}
}

// TestStewardBinaryUpgrade_UnreadablePendingDoesNotBlock: an unreadable
// pending.json does not block a steward binary upgrade (the recovery path; no
// guard can act on it either). It is warned about once. Launcher convergence
// stays fail-closed on it (see ..._UnreadableMarkerWarnsOnceAndStaysClosed).
func TestStewardBinaryUpgrade_UnreadablePendingDoesNotBlock(t *testing.T) {
	f := validLauncherFixture(t)
	require.NoError(t, launcherupdate.WritePending(f.paths, launcherupdate.Pending{Version: placeVersion}))
	require.NoError(t, os.WriteFile(f.paths.PendingPath(), []byte("{not json"), 0o600))
	logs := logging.NewCapturingLogger()
	f.c.logger = logs

	for i := 0; i < 2; i++ {
		err := f.c.selfFetchDesiredVersion(context.Background(), "v99.0.0")
		require.Error(t, err, "the served launcher bytes fail steward-binary verification")
		assert.NotErrorIs(t, err, errLauncherChangeInProgress)
	}
	assert.NotEmpty(t, f.requestsOn(stewardBinaryAuthenticatedRoute), "the self-fetch downloaded")

	swapped := false
	f.c.mu.Lock()
	f.c.lastStagedVersion = "v99.0.0"
	f.c.lastStagedBinaryPath = filepath.Join(t.TempDir(), "staged-steward")
	f.c.launcherSwapFunc = func(context.Context, string, string, string) error {
		swapped = true
		return nil
	}
	f.c.mu.Unlock()
	f.c.triggerVersionConvergence(context.Background(), "v99.0.0", false)
	assert.True(t, swapped, "the staged binary is swapped")

	warned := 0
	for _, m := range logs.WarnMessages {
		if strings.Contains(m, "pending launcher change cannot be read") {
			warned++
		}
	}
	assert.Equal(t, 1, warned, "the unreadable pending.json is warned about once")
}

// stoppingGuardSpawner fails the guard start the way the steward sees it when
// the service restart the guard begins stops the steward: the convergence
// context is cancelled and the start returns its error.
type stoppingGuardSpawner struct{ cancel context.CancelFunc }

func (s *stoppingGuardSpawner) Preflight(string) error { return nil }

func (s *stoppingGuardSpawner) Spawn(ctx context.Context, _ string) error {
	s.cancel()
	<-ctx.Done()
	return ctx.Err()
}

// TestTriggerLauncherConvergence_InterruptedPlacementIsInfo: a placement whose
// guard start ends with the steward stopping is logged at info level as an
// interrupted placement and records no failure; a guard start that fails while
// the steward runs is still a warning and a recorded failure.
func TestTriggerLauncherConvergence_InterruptedPlacementIsInfo(t *testing.T) {
	const interrupted = "Launcher convergence: placement interrupted because the steward is stopping; a placed change is left to its launcher guard"
	const failed = "Launcher convergence: placement failed; retrying on the next convergence tick"

	t.Run("steward stopping", func(t *testing.T) {
		f := validLauncherFixture(t)
		capLog := logging.NewCapturingLogger()
		f.c.logger = capLog
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		f.c.mu.Lock()
		f.c.launcherGuardSpawnerOverride = &stoppingGuardSpawner{cancel: cancel}
		f.c.mu.Unlock()

		f.c.triggerLauncherConvergence(ctx, placeVersion, false)

		entry, ok := capLog.FindInfo(interrupted)
		require.True(t, ok, "the interrupted placement is logged at info level")
		assert.Equal(t, placeVersion, entry["desired_launcher_version"])
		assert.Contains(t, entry["reason"], context.Canceled.Error())
		_, warned := capLog.FindWarn(failed)
		assert.False(t, warned, "an interrupted placement is not a placement failure")
		declared, state, _ := f.c.launcherPlacement()
		assert.Empty(t, declared+state, "no verdict is recorded for an interrupted placement")
	})
	t.Run("guard start fails", func(t *testing.T) {
		f := validLauncherFixture(t)
		capLog := logging.NewCapturingLogger()
		f.c.logger = capLog
		f.spawner.err = errors.New("guard registration refused")

		f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)

		_, ok := capLog.FindWarn(failed)
		assert.True(t, ok, "a real guard start failure stays a warning")
		_, info := capLog.FindInfo(interrupted)
		assert.False(t, info)
		_, state, reason := f.c.launcherPlacement()
		assert.Equal(t, cpTypes.LauncherPlacementFailed, state)
		assert.NotEmpty(t, reason)
	})
}
