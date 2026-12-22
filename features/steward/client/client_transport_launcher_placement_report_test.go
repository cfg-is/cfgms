// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
// Tests for the launcher placement report a steward sends in its heartbeat:
// the declared launcher version and whether placing it failed and why.
package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/steward/launcherupdate"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
	"github.com/cfgis/cfgms/pkg/version"
)

// placementReport is the (declared, state, reason) triple a heartbeat carries.
type placementReport struct{ declared, state, reason string }

func (f launcherFixture) report() placementReport {
	d, s, r := f.c.launcherPlacement()
	return placementReport{d, s, r}
}

// assertPlacementFailed proves the steward reports placing v as failed with a
// reason that contains every part of want.
func (f launcherFixture) assertPlacementFailed(t *testing.T, v string, want ...string) placementReport {
	t.Helper()
	got := f.report()
	assert.Equal(t, v, got.declared)
	assert.Equal(t, cpTypes.LauncherPlacementFailed, got.state)
	for _, w := range want {
		assert.Contains(t, got.reason, w)
	}
	assert.NotContains(t, got.reason, launcherPlacementPrefix, "the PlaceLauncher prefix is dropped")
	assert.LessOrEqual(t, len(got.reason), cpTypes.MaxLauncherPlacementErrorLen)
	return got
}

func (f launcherFixture) assertPlacementOK(t *testing.T, v string) {
	t.Helper()
	assert.Equal(t, placementReport{v, cpTypes.LauncherPlacementOK, ""}, f.report())
}

func TestLauncherConvergeState_PlacementReport(t *testing.T) {
	var s launcherConvergeState
	report := func() placementReport {
		d, st, r := s.placementReport()
		return placementReport{d, st, r}
	}
	assert.Equal(t, placementReport{}, report(), "nothing observed yet: not reported")

	s.observeDeclaration("")
	assert.Equal(t, placementReport{"", "none", ""}, report(), "an empty declaration reports none at once")

	s.observeDeclaration("v1.1.0")
	assert.Equal(t, placementReport{}, report(), "declared, no run judged it yet: not reported")

	s.recordFailure("v1.0.9", "for another version")
	assert.Equal(t, placementReport{}, report(), "a failure for another version is no verdict on this one")

	s.clearFailure("v1.1.0")
	assert.Equal(t, placementReport{"v1.1.0", "ok", ""}, report(), "a run cleared it: ok")

	s.recordFailure("v1.1.0", "boom")
	assert.Equal(t, placementReport{"v1.1.0", "failed", "boom"}, report())
	s.observeDeclaration("v1.1.0")
	assert.Equal(t, placementReport{"v1.1.0", "failed", "boom"}, report(), "the same declaration keeps the verdict")

	s.observeDeclaration("v1.2.0")
	assert.Equal(t, placementReport{}, report(), "a declaration change resets the verdict")
	s.recordFailure("v1.1.0", "late run for the old declaration")
	s.clearFailure("v1.1.0")
	assert.Equal(t, placementReport{}, report(), "a late run for the old declaration is no verdict on the new one")
	s.observeDeclaration("v1.1.0")
	assert.Equal(t, placementReport{}, report(), "the old failure does not come back")

	s.recordFailure("v1.1.0", strings.Repeat("€", 200))
	got := report()
	assert.Equal(t, "failed", got.state)
	assert.LessOrEqual(t, len(got.reason), cpTypes.MaxLauncherPlacementErrorLen)
	assert.True(t, strings.HasPrefix(strings.Repeat("€", 200), got.reason), "cut on a rune boundary")

	s.recordFailure("v1.1.0", "schtasks: \x81\x82 refused")
	got = report()
	assert.True(t, utf8.ValidString(got.reason), "the reported reason is valid UTF-8")
	assert.Equal(t, "schtasks:  refused", got.reason)

	s.clearFailure("v1.1.0")
	assert.Equal(t, placementReport{"v1.1.0", "ok", ""}, report())

	s.recordFailure("v1.1.0", "boom")
	s.observeDeclaration("")
	assert.Equal(t, placementReport{"", "none", ""}, report(), "a halt reports none")
	s.observeDeclaration("v1.1.0")
	assert.Equal(t, placementReport{}, report(), "declared again after a halt: no verdict yet")
}

// TestTriggerLauncherConvergence_ReportsEachFailure drives every path that ends
// a convergence without placing for a reason an admin must act on and proves
// the steward reports it with the declared version.
func TestTriggerLauncherConvergence_ReportsEachFailure(t *testing.T) {
	otherSigner := func(t *testing.T) launcherFixture {
		s, attacker := newLauncherSigner(t), newLauncherSigner(t)
		content := []byte("candidate launcher v1.1.0")
		sig := attacker.signLauncher(t, computeSHA256(content), placeVersion, runtime.GOOS, runtime.GOARCH)
		return newLauncherFixture(t, selfFetchServerConfig{content: content, signature: sig, publisher: "hdr-value-attacker"}, s.store)
	}
	// credentialUser and credentialMarker fill the userinfo of a base URL the
	// steward cannot parse; neither may appear in the reported reason.
	credentialUser := "operator-" + strconv.Itoa(os.Getpid())
	credentialMarker := "marker-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	cases := []struct {
		name    string
		desired string
		fixture func(t *testing.T) launcherFixture
		setup   func(t *testing.T, f launcherFixture)
		want    []string
		// exact, when set, is the whole reported reason.
		exact  string
		absent []string
	}{
		{
			name: "invalid version format", desired: "latest",
			want: []string{"not a valid version"},
		},
		{
			name: "not launcher-managed", desired: placeVersion,
			setup: func(_ *testing.T, f launcherFixture) {
				f.c.mu.Lock()
				f.c.launcherManaged = false
				f.c.mu.Unlock()
			},
			want: []string{"steward is not launcher-managed"},
		},
		{
			name: "pending marker unreadable", desired: placeVersion,
			setup: func(t *testing.T, f launcherFixture) {
				require.NoError(t, launcherupdate.WriteResult(f.paths, launcherupdate.Result{Version: "v1.0.5", State: launcherupdate.StateCommitted}))
				require.NoError(t, os.WriteFile(f.paths.PendingPath(), []byte("{not json"), 0o600))
			},
			want:   []string{launcherReasonPendingRead},
			absent: []string{"pending.json", "invalid character"},
		},
		{
			name: "result marker unreadable", desired: placeVersion,
			setup: func(t *testing.T, f launcherFixture) {
				require.NoError(t, launcherupdate.WriteResult(f.paths, launcherupdate.Result{Version: "v1.0.5", State: launcherupdate.StateCommitted}))
				require.NoError(t, os.WriteFile(f.paths.ResultPath(), []byte("{not json"), 0o600))
			},
			want:   []string{launcherReasonResultRead},
			absent: []string{"result.json", "invalid character"},
		},
		{
			name: "committed launcher reports another version", desired: placeVersion,
			setup: func(t *testing.T, f launcherFixture) { f.commitLauncherAtFixedPath(t, placeVersion) },
			want:  []string{"runs as v1.0.0", "not placed again"},
		},
		{
			name: "committed launcher reports no version", desired: placeVersion,
			setup: func(t *testing.T, f launcherFixture) {
				f.commitLauncherAtFixedPath(t, placeVersion)
				t.Setenv(version.EnvLauncherVersion, "")
			},
			want: []string{"runs as no version"},
		},
		{
			name: "last change rolled back", desired: placeVersion,
			setup: func(t *testing.T, f launcherFixture) {
				require.NoError(t, launcherupdate.WriteResult(f.paths, launcherupdate.Result{
					Version: placeVersion, State: launcherupdate.StateRolledBack, Reason: "launcher did not commit",
				}))
			},
			want: []string{"rolled back", "retried after the declaration changes", "launcher did not commit"},
		},
		{
			name: "downgrade not authorized", desired: placeVersion,
			setup: func(t *testing.T, _ launcherFixture) { t.Setenv(version.EnvLauncherVersion, "v2.0.0") },
			want:  []string{"downgrade from the running launcher v2.0.0 is not authorized"},
		},
		{
			name: "no launcher guard can run: OS facility missing", desired: placeVersion,
			setup: func(_ *testing.T, f launcherFixture) {
				f.spawner.preflightErr = fmt.Errorf("%w: stat /usr/bin/systemctl: no such file or directory", launcherupdate.ErrUnsupported)
			},
			exact:  launcherReasonNoGuard + ": " + launcherupdate.GuardFacility + " is not available",
			absent: []string{"/usr/bin/systemctl"},
		},
		{
			name: "no launcher guard can run: untrusted directory", desired: placeVersion,
			setup: func(_ *testing.T, f launcherFixture) {
				f.spawner.preflightErr = fmt.Errorf("%w: /opt/cfgms/versions is owned by uid 1001, not 0", launcherupdate.ErrUntrustedDir)
			},
			exact:  launcherReasonNoGuard + ": " + launcherDetailUntrusted,
			absent: []string{"/opt/cfgms", "uid 1001"},
		},
		{
			name: "no launcher guard can run: other refusal", desired: placeVersion,
			setup: func(_ *testing.T, f launcherFixture) {
				f.spawner.preflightErr = errors.New(`launcherupdate: guard executable "/home/alice/cfgms-steward" is not under /opt/cfgms/versions`)
			},
			exact:  launcherReasonNoGuard,
			absent: []string{"alice", "/opt/cfgms"},
		},
		{
			name: "no launcher guard can run: real OS mechanism", desired: placeVersion,
			// The real mechanism of this OS refuses the test binary, which is
			// not under the launcher root's versions/.
			setup: func(_ *testing.T, f launcherFixture) {
				f.c.mu.Lock()
				f.c.launcherGuardSpawnerOverride = launcherupdate.NewGuardSpawner()
				f.c.mu.Unlock()
			},
			exact: launcherReasonNoGuard,
		},
		{
			name: "download refused", desired: placeVersion,
			fixture: func(t *testing.T) launcherFixture {
				return newLauncherFixture(t, selfFetchServerConfig{
					routeStatus: map[string]int{launcherAuthenticatedRoute: http.StatusForbidden},
				}, newLauncherSigner(t).store)
			},
			want: []string{"the controller answered HTTP 403 to the launcher download"},
		},
		{
			name: "not published under any tenant", desired: placeVersion,
			fixture: func(t *testing.T) launcherFixture {
				return newLauncherFixture(t, selfFetchServerConfig{
					content: []byte("x"), okTenants: map[string]bool{"other-tenant": true},
				}, newLauncherSigner(t).store)
			},
			want: []string{"launcher " + placeVersion + " not found for " + runtime.GOOS + "/" + runtime.GOARCH},
		},
		{
			name: "signature does not verify", desired: placeVersion, fixture: otherSigner,
			want:   []string{launcherReasonSignature},
			absent: []string{"hdr-value-attacker"},
		},
		{
			name: "guard does not start: command output", desired: placeVersion,
			setup: func(_ *testing.T, f launcherFixture) {
				f.spawner.err = errors.New("schtasks.exe /Create: exit status 1: ERROR: \x81\x82 access denied for CORP\\svc-cfgms S-1-5-21-1004336348-1177238915-682003330-512 at C:\\ProgramData\\cfgms\\guard-task.xml")
			},
			exact:  launcherReasonGuardStart,
			absent: []string{"schtasks", "svc-cfgms", "S-1-5-21", "ProgramData"},
		},
		{
			name: "guard does not start: not running in time", desired: placeVersion,
			setup: func(_ *testing.T, f launcherFixture) {
				f.spawner.err = fmt.Errorf("%w within 30s", launcherupdate.ErrGuardNotStarted)
			},
			exact: launcherReasonGuardStart + ": " + launcherDetailGuardNotUp,
		},
		{
			name: "placement step fails", desired: placeVersion,
			// A non-empty directory where the incoming copy goes makes the
			// move into the fixed path fail on every OS and for root.
			setup: func(t *testing.T, f launcherFixture) {
				require.NoError(t, os.MkdirAll(filepath.Join(f.paths.IncomingPath(), "blocker"), 0o755))
			},
			exact:  launcherReasonPlace,
			absent: []string{"blocker", "incoming"},
		},
		{
			name: "download fails without an answer", desired: placeVersion,
			setup: func(_ *testing.T, f launcherFixture) { f.srv.Close() },
			want:  []string{launcherReasonDownloadFailed},
			// The transport error names the request URL.
			absent: []string{"127.0.0.1", "tenant="},
		},
		{
			name: "download address not configured", desired: placeVersion,
			setup: func(_ *testing.T, f launcherFixture) {
				f.c.mu.Lock()
				f.c.controllerHTTPSBaseURL = ""
				f.c.mu.Unlock()
			},
			want: []string{launcherReasonFetchNotConfigured},
		},
		{
			name: "download address with credentials cannot be parsed", desired: placeVersion,
			setup: func(_ *testing.T, f launcherFixture) {
				f.c.mu.Lock()
				// Built at run time: an unparseable base URL whose userinfo
				// carries a marker value that must never reach the reason.
				f.c.controllerHTTPSBaseURL = "https" + "://" + credentialUser + ":" + credentialMarker + "@" + "bad host/"
				f.c.mu.Unlock()
			},
			want:   []string{launcherReasonFetchSetup},
			absent: []string{credentialMarker, credentialUser},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var f launcherFixture
			if tc.fixture != nil {
				f = tc.fixture(t)
			} else {
				f = validLauncherFixture(t)
			}
			if tc.setup != nil {
				tc.setup(t, f)
			}
			f.c.triggerLauncherConvergence(context.Background(), tc.desired, false)
			got := f.assertPlacementFailed(t, tc.desired, tc.want...)
			if tc.exact != "" {
				assert.Equal(t, tc.exact, got.reason)
			}
			for _, a := range append(tc.absent, f.paths.Root, f.paths.LauncherPath, f.c.certStoreDir) {
				assert.NotContains(t, got.reason, a)
			}
			assert.NotContains(t, got.reason, "\n")
			assert.True(t, utf8.ValidString(got.reason))
		})
	}
}

// TestTriggerLauncherConvergence_ReportClearedWhenSettled: a recorded failure
// is cleared by a run that places the declared launcher, finds it already
// running, or finds a change pending (its guard owns it).
func TestTriggerLauncherConvergence_ReportClearedWhenSettled(t *testing.T) {
	failFirst := func(t *testing.T) launcherFixture {
		t.Helper()
		f := validLauncherFixture(t)
		f.spawner.preflightErr = launcherupdate.ErrUnsupported
		f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
		f.assertPlacementFailed(t, placeVersion, launcherReasonNoGuard)
		f.spawner.preflightErr = nil
		return f
	}

	t.Run("placed", func(t *testing.T) {
		f := failFirst(t)
		f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
		f.assertLauncherPlaced(t, placeVersion)
		f.assertPlacementOK(t, placeVersion)
	})
	t.Run("already running", func(t *testing.T) {
		f := failFirst(t)
		t.Setenv(version.EnvLauncherVersion, placeVersion)
		f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
		f.assertPlacementOK(t, placeVersion)
	})
	t.Run("change pending", func(t *testing.T) {
		f := failFirst(t)
		require.NoError(t, launcherupdate.WritePending(f.paths, launcherupdate.Pending{Version: "v1.0.5"}))
		f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
		assert.Empty(t, f.rec.seen())
		f.assertPlacementOK(t, placeVersion)
	})
	t.Run("never failed", func(t *testing.T) {
		f := validLauncherFixture(t)
		f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
		f.assertLauncherPlaced(t, placeVersion)
		f.assertPlacementOK(t, placeVersion)
	})
}

// TestTriggerLauncherConvergence_TransientSkipsKeepTheReport: a run that skips
// for a transient reason (not settled, another run, a steward binary upgrade
// before or during the placement) leaves the recorded failure as it was.
func TestTriggerLauncherConvergence_TransientSkipsKeepTheReport(t *testing.T) {
	const earlier = "an earlier failure"
	cases := []struct {
		name  string
		setup func(t *testing.T, f launcherFixture) (cleanup func())
	}{
		{"not yet settled", func(_ *testing.T, f launcherFixture) func() {
			f.startedAgo(0)
			return func() {}
		}},
		{"convergence already running", func(_ *testing.T, f launcherFixture) func() {
			f.c.launcherConverge.running.Store(true)
			return func() { f.c.launcherConverge.running.Store(false) }
		}},
		{"steward binary upgrade busy", func(_ *testing.T, f launcherFixture) func() {
			return f.c.stewardBinaryUpgradeStarted()
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := validLauncherFixture(t)
			f.c.launcherConverge.observeDeclaration(placeVersion)
			f.c.launcherConverge.recordFailure(placeVersion, earlier)
			done := tc.setup(t, f)
			f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
			done()
			assert.Empty(t, f.rec.seen())
			assert.Equal(t, placementReport{placeVersion, "failed", earlier}, f.report())
		})
	}

	t.Run("steward binary upgrade starts during the download", func(t *testing.T) {
		f, release := heldLauncherFixture(t, launcherAuthenticatedRoute)
		f.c.launcherConverge.observeDeclaration(placeVersion)
		f.c.launcherConverge.recordFailure(placeVersion, earlier)
		ran := make(chan struct{})
		go func() {
			defer close(ran)
			f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
		}()
		waitForRequest(t, f, launcherAuthenticatedRoute)
		done := f.c.stewardBinaryUpgradeStarted()
		defer done()
		release()
		select {
		case <-ran:
		case <-time.After(30 * time.Second):
			t.Fatal("the launcher convergence did not end")
		}
		f.assertNoLauncherChange(t)
		assert.Equal(t, placementReport{placeVersion, "failed", earlier}, f.report())
	})
}

// TestTriggerLauncherConvergence_ReportFollowsTheDeclaration: a halt (empty
// declaration) reports "none" at once, and a declaration that changes away
// from a failed version is not reported until a run for it reaches a verdict.
func TestTriggerLauncherConvergence_ReportFollowsTheDeclaration(t *testing.T) {
	f := validLauncherFixture(t)
	assert.Equal(t, placementReport{}, f.report(), "no config observed yet")

	t.Setenv(version.EnvLauncherVersion, "v2.0.0")
	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	f.assertPlacementFailed(t, placeVersion, "not authorized")

	f.c.triggerLauncherConvergence(context.Background(), "", false)
	assert.Equal(t, placementReport{"", "none", ""}, f.report())

	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	f.assertPlacementFailed(t, placeVersion, "not authorized")

	// Not settled: the run for the new declaration does nothing yet, so it is
	// not reported (the controller keeps what it stored) instead of "ok".
	f.startedAgo(0)
	f.c.triggerLauncherConvergence(context.Background(), "v2.1.0", false)
	assert.Equal(t, placementReport{}, f.report())
}

// TestSyncConfigNow_ReportsTheDeliveredDeclaration: the config-apply path
// observes the declaration at once, so the next heartbeat reports it.
func TestSyncConfigNow_ReportsTheDeliveredDeclaration(t *testing.T) {
	f := validLauncherFixture(t)
	t.Setenv(version.EnvLauncherVersion, "v2.0.0")
	f.deliverLauncherConfig(t, placeVersion, false)

	require.NoError(t, f.c.syncConfigNow(context.Background(), "on-connect", nil))
	f.waitLauncherConvergence(t)

	f.assertPlacementFailed(t, placeVersion, "downgrade from the running launcher v2.0.0 is not authorized")
}

// TestSendHeartbeat_CarriesLauncherPlacement verifies the heartbeat carries the
// declared version and the placement state and error through a real in-memory
// control plane, also for a steward that is not launcher-managed.
func TestSendHeartbeat_CarriesLauncherPlacement(t *testing.T) {
	settled := func(c *TransportClient) {
		c.launcherConverge.mu.Lock()
		c.launcherConverge.processStart = time.Now().Add(-LauncherPlacementSettle)
		c.launcherConverge.mu.Unlock()
	}

	t.Run("no config observed", func(t *testing.T) {
		hb := sendHeartbeatFromClient(t, func(c *TransportClient) { c.launcherManaged = true })
		assert.Empty(t, hb.LauncherDeclaredVersion)
		assert.Empty(t, hb.LauncherPlacementState)
		assert.Empty(t, hb.LauncherPlacementError)
	})
	t.Run("not launcher-managed with a declared version", func(t *testing.T) {
		hb := sendHeartbeatFromClient(t, func(c *TransportClient) {
			c.launcherManaged = false
			settled(c)
			c.triggerLauncherConvergence(context.Background(), "v1.4.0", false)
		})
		assert.Equal(t, "v1.4.0", hb.LauncherDeclaredVersion)
		assert.Equal(t, "failed", hb.LauncherPlacementState)
		assert.Equal(t, "steward is not launcher-managed", hb.LauncherPlacementError)
	})
	t.Run("halted", func(t *testing.T) {
		hb := sendHeartbeatFromClient(t, func(c *TransportClient) {
			c.launcherManaged = true
			c.triggerLauncherConvergence(context.Background(), "", false)
		})
		assert.Empty(t, hb.LauncherDeclaredVersion)
		assert.Equal(t, "none", hb.LauncherPlacementState)
		assert.Empty(t, hb.LauncherPlacementError)
	})
	t.Run("declared, no run judged it yet", func(t *testing.T) {
		hb := sendHeartbeatFromClient(t, func(c *TransportClient) {
			c.launcherManaged = true
			c.launcherConverge.mu.Lock()
			c.launcherConverge.processStart = time.Now()
			c.launcherConverge.mu.Unlock()
			c.triggerLauncherConvergence(context.Background(), "v1.4.0", false)
		})
		assert.Empty(t, hb.LauncherDeclaredVersion)
		assert.Empty(t, hb.LauncherPlacementState, "not reported: the controller keeps what it stored")
		assert.Empty(t, hb.LauncherPlacementError)
	})
	t.Run("declared and running", func(t *testing.T) {
		t.Setenv(version.EnvLauncherVersion, "v1.4.0")
		hb := sendHeartbeatFromClient(t, func(c *TransportClient) {
			c.launcherManaged = true
			settled(c)
			c.triggerLauncherConvergence(context.Background(), "v1.4.0", false)
		})
		assert.Equal(t, "v1.4.0", hb.LauncherDeclaredVersion)
		assert.Equal(t, "ok", hb.LauncherPlacementState)
		assert.Empty(t, hb.LauncherPlacementError)
	})
}

// TestPlacementReport_NoVerdictBeforeTheRunAfterARestart: a steward that
// restarts with a placement failure that persists (here no guard can run on
// the host) reports nothing while its on-connect config apply waits for the
// steward to settle, so the controller keeps the "failed" it stored instead of
// hearing "ok" before any check; the run after the wait records the failure
// again.
func TestPlacementReport_NoVerdictBeforeTheRunAfterARestart(t *testing.T) {
	f := validLauncherFixture(t)
	f.spawner.preflightErr = launcherupdate.ErrUnsupported
	waits, fire := f.holdSettleWait(t)
	f.deliverLauncherConfig(t, placeVersion, false)

	require.NoError(t, f.c.syncConfigNow(context.Background(), "on-connect", nil))
	awaitSettleWait(t, waits)
	assert.Equal(t, placementReport{}, f.report(), "no run has judged the declaration in this process yet")

	// A convergence tick meanwhile is not settled either: still no verdict.
	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	assert.Equal(t, placementReport{}, f.report())

	fire()
	f.waitLauncherConvergence(t)
	f.assertPlacementFailed(t, placeVersion, launcherReasonNoGuard)
}

// TestPlacementReport_SkippedRunReachesNoVerdict: a run for a new declaration
// that is skipped because another convergence runs reports nothing for it,
// not "ok"; the next run that judges it reports its verdict.
func TestPlacementReport_SkippedRunReachesNoVerdict(t *testing.T) {
	f := validLauncherFixture(t)
	t.Setenv(version.EnvLauncherVersion, placeVersion)
	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	f.assertPlacementOK(t, placeVersion)

	f.c.launcherConverge.running.Store(true)
	f.c.triggerLauncherConvergence(context.Background(), "v1.2.0", false)
	assert.Equal(t, placementReport{}, f.report(), "skipped: no verdict on v1.2.0")
	f.c.launcherConverge.running.Store(false)

	t.Setenv(version.EnvLauncherVersion, "v1.2.0")
	f.c.triggerLauncherConvergence(context.Background(), "v1.2.0", false)
	f.assertPlacementOK(t, "v1.2.0")
}

// TestPlacementReport_HaltReportsNoneAtOnce: an empty declaration reports
// "none" at once, even on a steward that has not settled and while another
// convergence runs; declaring a version again reports nothing until a run
// judges it.
func TestPlacementReport_HaltReportsNoneAtOnce(t *testing.T) {
	f := validLauncherFixture(t)
	t.Setenv(version.EnvLauncherVersion, "v2.0.0")
	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	f.assertPlacementFailed(t, placeVersion, "not authorized")

	f.startedAgo(0)
	f.c.launcherConverge.running.Store(true)
	f.c.triggerLauncherConvergence(context.Background(), "", false)
	assert.Equal(t, placementReport{"", "none", ""}, f.report())

	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	assert.Equal(t, placementReport{}, f.report(), "declared again: no verdict yet")
	f.c.launcherConverge.running.Store(false)

	f.startedAgo(LauncherPlacementSettle)
	f.c.triggerLauncherConvergence(context.Background(), placeVersion, false)
	f.assertPlacementFailed(t, placeVersion, "not authorized")
}

// tickFixture serves a launcher signed for placeVersion, answers the
// steward-binary routes 404 and holds every request on heldRoute until the
// returned release func is called. The last stored config declares
// desiredVersion and launcher placeVersion, as a convergence tick finds it.
func tickFixture(t *testing.T, heldRoute, desiredVersion string) (launcherFixture, func()) {
	t.Helper()
	f, release := heldLauncherFixtureWith(t, heldRoute, map[string]int{
		stewardBinaryAuthenticatedRoute: http.StatusNotFound,
		stewardBinaryPublicRoute:        http.StatusNotFound,
	})
	f.c.lastConfigMu.Lock()
	f.c.lastConfigYAML = launcherCfgYAML(t, desiredVersion, placeVersion)
	f.c.lastConfigVersion = "v-tick"
	f.c.lastConfigMu.Unlock()
	return f, release
}

// haltDuringTheTick runs a convergence tick, waits until the controller holds
// its request on heldRoute and applies a config halting the launcher, which
// must not wait for the tick. It then releases the request, waits for the
// tick and checks that the halt is in force.
func haltDuringTheTick(t *testing.T, f launcherFixture, heldRoute string, release func()) {
	t.Helper()
	// The controller's next config halts the launcher.
	f.deliverLauncherConfig(t, "", false)
	ticked := make(chan error, 1)
	go func() { ticked <- f.c.TriggerConvergence(context.Background()) }()
	waitForRequest(t, f, heldRoute)

	synced := make(chan error, 1)
	go func() { synced <- f.c.syncConfigNow(context.Background(), "sync_config_halt", nil) }()
	require.NoError(t, awaitResult(t, synced, "the halt applied during the tick"))

	release()
	require.NoError(t, awaitResult(t, ticked, "the convergence tick"))
	f.waitLauncherConvergence(t)
	f.c.lastConfigMu.RLock()
	version := f.c.lastConfigVersion
	f.c.lastConfigMu.RUnlock()
	assert.Equal(t, "v-delivered-1", version, "the halt is the config in force")
	assert.Equal(t, placementReport{"", "none", ""}, f.report(), "the halt is the declaration in force")
}

// TestTriggerConvergence_HaltDuringTheStewardBinaryStepPlacesNothing: a
// config halting the launcher that the controller delivers while a
// convergence tick is in its steward-binary step (the self-fetch is held by
// the controller) is applied at once, and the tick then skips its launcher
// step: no launcher is downloaded or placed.
func TestTriggerConvergence_HaltDuringTheStewardBinaryStepPlacesNothing(t *testing.T) {
	f, release := tickFixture(t, stewardBinaryAuthenticatedRoute, "v99.0.0")

	haltDuringTheTick(t, f, stewardBinaryAuthenticatedRoute, release)

	f.assertLauncherUntouched(t)
}

// TestTriggerConvergence_HaltDuringTheLauncherDownloadPlacesNothing: a config
// halting the launcher that the controller delivers while a convergence tick
// downloads the declared launcher is applied at once, and the placement ends
// once the download completes: nothing is placed and no guard starts.
func TestTriggerConvergence_HaltDuringTheLauncherDownloadPlacesNothing(t *testing.T) {
	f, release := tickFixture(t, launcherAuthenticatedRoute, "")

	haltDuringTheTick(t, f, launcherAuthenticatedRoute, release)

	f.assertNoLauncherChange(t)
}

// TestSendHeartbeat_InvalidUTF8PlacementReasonReachesTheController: a recorded
// reason holding bytes that are not valid UTF-8 (raw command output in a
// non-UTF-8 code page) does not stop the heartbeat: it travels through the
// real gRPC control plane (protobuf marshalling) to the controller.
func TestSendHeartbeat_InvalidUTF8PlacementReasonReachesTheController(t *testing.T) {
	ctl := newReportOnlyController(t)
	prov := grpcCP.New(grpcCP.ModeClient)
	mgr := ctl.clientCertManager(t, reportOnlyStewardID)
	tlsCfg, err := mgr.CreateOnDemandClientTLSConfig(ctl.caPEM, tls.VersionTLS13)
	require.NoError(t, err)
	tlsCfg.NextProtos = []string{quictransport.ALPNProtocol}
	require.NoError(t, prov.Initialize(context.Background(), map[string]interface{}{
		"mode": "client", "addr": ctl.addr, "tls_config": tlsCfg, "steward_id": reportOnlyStewardID,
	}))
	require.NoError(t, prov.Start(context.Background()))
	t.Cleanup(func() { _ = prov.Stop(context.Background()) })

	c, err := NewTransportClient(&TransportConfig{ControllerURL: ctl.addr, Logger: newTestLogger(t)})
	require.NoError(t, err)
	c.SetStewardID(reportOnlyStewardID)
	c.mu.Lock()
	c.controlPlane = prov
	c.mu.Unlock()
	c.launcherConverge.observeDeclaration("v1.4.0")
	c.launcherConverge.recordFailure("v1.4.0", "schtasks: \x81\x82 Zugriff verweigert")

	require.NoError(t, c.SendHeartbeat(context.Background(), c.heartbeatStatus(), nil))
	select {
	case hb := <-ctl.heartbeats:
		assert.Equal(t, "v1.4.0", hb.LauncherDeclaredVersion)
		assert.Equal(t, cpTypes.LauncherPlacementFailed, hb.LauncherPlacementState)
		assert.Equal(t, "schtasks:  Zugriff verweigert", hb.LauncherPlacementError)
	case <-time.After(10 * time.Second):
		t.Fatal("the heartbeat with the placement failure never reached the controller")
	}
}
