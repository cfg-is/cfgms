// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"net/http"
	"net/url"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/service"
	stewarddna "github.com/cfgis/cfgms/features/steward/dna"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	entitygraphtypes "github.com/cfgis/cfgms/pkg/entitygraph/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// paOther returns an operating system and an architecture that both differ from
// the host's Go runtime ones, so a negative selector match is meaningful on
// every CI leg.
func paOther() (goos, goarch string) {
	goos, goarch = "windows", "arm64"
	if runtime.GOOS == goos {
		goos = "linux"
	}
	if runtime.GOARCH == goarch {
		goarch = "amd64"
	}
	return goos, goarch
}

// registerOSArchSteward registers a steward whose DNA carries only what a
// steward in the field reports for its platform: "os" and, when cpuArch is not
// empty, "cpu_arch". It carries no runtime_os, runtime_arch, platform or arch.
func registerOSArchSteward(t *testing.T, svc *service.ControllerService, id, tenantID, goos, cpuArch string) {
	t.Helper()
	attrs := map[string]string{"os": goos}
	if cpuArch != "" {
		attrs["cpu_arch"] = cpuArch
	}
	require.NoError(t, svc.RegisterStewardWithAttributes(id, tenantID, "localhost:7100", "online", attrs))
}

// paReachByStatus says, per steward status, whether the rollout coverage check
// counts the steward: a deregistered or revoked record is kept for audit but no
// declaration reaches it; a lost or tampered steward can return and is counted.
var paReachByStatus = map[string]bool{
	string(business.StewardStatusDeregistered): false,
	string(business.StewardStatusRevoked):      false,
	string(business.StewardStatusLost):         true,
	string(business.StewardStatusTampered):     true,
}

// paListIDs returns the steward list GET /api/v1/stewards?<rawQuery> serves a
// root admin, keyed by steward ID.
func paListIDs(t *testing.T, server *Server, rawQuery string) map[string]StewardInfo {
	t.Helper()
	out := make(map[string]StewardInfo)
	for _, s := range listStewardsAsRoot(t, server, rawQuery) {
		out[s.ID] = s
	}
	return out
}

// TestPlatformArch_FleetSelectorsAndStewardAPI proves that a steward whose DNA
// comes from this host's real CPU and OS collectors is matched by the arch: and
// platform: selectors of the steward list (the path `cfg steward list <selector>`
// uses), and that the steward list, detail and DNA responses report its
// architecture. The fragments carry only "os" and "cpu_arch"; the controller
// derives platform and arch from them.
func TestPlatformArch_FleetSelectorsAndStewardAPI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	attrs := make(map[string]string)
	// The collectors set cpu_arch and os from the Go runtime before any optional
	// lookup; an error reports only that an optional detail could not be read.
	if err := stewarddna.NewHardwareCollector(ctx).CollectCPU(ctx, attrs); err != nil {
		t.Logf("CollectCPU reported an optional detail it could not read: %v", err)
	}
	if err := stewarddna.NewSoftwareCollector(ctx).CollectOS(ctx, attrs); err != nil {
		t.Logf("CollectOS reported an optional detail it could not read: %v", err)
	}
	frags, _, err := stewarddna.PartitionHostFacts(attrs, entitygraphtypes.DefaultTaxonomy(), nil)
	require.NoError(t, err)
	require.NotEmpty(t, frags)

	server, svc, _ := versionTestServer(t)
	const realID, otherID = "pa-real-host", "pa-other-host"

	require.NoError(t, svc.RegisterSteward(realID, "test-tenant", "addr-1", "active"))
	status, err := svc.SyncDNA(ctxkeys.WithSystem(ctx), &common.DNA{Id: realID, Fragments: frags})
	require.NoError(t, err)
	require.Equal(t, common.Status_OK, status.Code, status.Message)

	otherOS, otherArch := paOther()
	require.NoError(t, svc.RegisterSteward(otherID, "test-tenant", "addr-2", "active"))
	require.True(t, svc.SetStewardDNA(otherID, &common.DNA{Id: otherID, Fragments: []*common.Fragment{
		mustAPIFrag(t, "host:os", map[string]interface{}{"os": otherOS}),
		mustAPIFrag(t, "host:cpu", map[string]interface{}{"cpu_arch": otherArch}),
	}}))

	for _, tc := range []struct {
		selector          string
		wantReal, wantOth bool
	}{
		{"arch:" + runtime.GOARCH, true, false},
		{"platform:" + runtime.GOOS, true, false},
		{"platform:" + runtime.GOOS + " arch:" + runtime.GOARCH, true, false},
		{"arch:" + otherArch, false, true},
		{"platform:" + otherOS, false, true},
	} {
		got := paListIDs(t, server, url.Values{"q": {tc.selector}}.Encode())
		_, hasReal := got[realID]
		_, hasOther := got[otherID]
		assert.Equal(t, tc.wantReal, hasReal, "selector %q: real-collector steward", tc.selector)
		assert.Equal(t, tc.wantOth, hasOther, "selector %q: other-platform steward", tc.selector)
		if hasReal {
			require.NotNil(t, got[realID].DNA, "selector %q", tc.selector)
			assert.Equal(t, runtime.GOARCH, got[realID].DNA.Architecture,
				"selector list (?q=%s) reports the architecture", tc.selector)
		}
	}

	// The fleet query the selector list runs reads the same derived keys.
	results, err := server.fleetQuery.Search(ctxkeys.WithSystem(ctx), fleet.Filter{
		Platform: runtime.GOOS, Architecture: runtime.GOARCH,
	})
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.Equal(t, realID, results[0].ID)
	assert.Equal(t, runtime.GOARCH, results[0].Architecture)

	// Unfiltered steward list (node-local view).
	listed, ok := paListIDs(t, server, "")[realID]
	require.True(t, ok, "the unfiltered list carries the steward")
	require.NotNil(t, listed.DNA)
	assert.Equal(t, runtime.GOARCH, listed.DNA.Architecture, "steward list reports the architecture")
	assert.Equal(t, runtime.GOOS, listed.DNA.Attributes["platform"])

	// Steward detail: GET /api/v1/stewards/{id}.
	detail := getStewardAsRoot(t, server, realID)
	require.NotNil(t, detail.DNA)
	assert.Equal(t, runtime.GOARCH, detail.DNA.Architecture, "steward detail reports the architecture")
	assert.Equal(t, runtime.GOOS, detail.DNA.Attributes["platform"])

	// Steward DNA: GET /api/v1/stewards/{id}/dna.
	rec := getStewardDNAAsRoot(t, server, realID, "")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var dna DNAInfo
	handlersstewardsCharData(t, rec, &dna)
	assert.Equal(t, runtime.GOARCH, dna.Architecture, "steward DNA reports the architecture")
	assert.Equal(t, runtime.GOOS, dna.OS)
}

// TestPlatformArch_LauncherRolloutCoverage proves the launcher rollout's
// per-platform approval check covers stewards that report only "os" and
// "cpu_arch", for a steward-scoped and a tenant-scoped rollout, and skips a
// steward that reported no cpu_arch or that the declaration cannot reach
// (deregistered, revoked).
func TestPlatformArch_LauncherRolloutCoverage(t *testing.T) {
	t.Parallel()
	t.Run("os and cpu_arch stewards need their platform approved", func(t *testing.T) {
		f := newLauncherRolloutFixture(t)
		svc := f.srv.controllerService
		registerOSArchSteward(t, svc, "pa-linux", approveTestTenant, "linux", "amd64")
		registerOSArchSteward(t, svc, "pa-win", approveTestTenant, "windows", "amd64")
		f.approveLauncherFor("default", lrVersion, "linux", "amd64")

		f.requireRefusedNotApproved(f.start(`{"steward_id":"pa-win","version":"`+lrVersion+`"}`), "windows/amd64")
		f.requireRefusedNotApproved(f.start(tenantBody(approveTestTenant, lrVersion)), "windows/amd64")

		rec := f.start(`{"steward_id":"pa-linux","version":"` + lrVersion + `"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

		f.approveLauncherFor("default", lrVersion, "windows", "amd64")
		rec = f.start(tenantBody(approveTestTenant, lrVersion))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.NotNil(t, f.tenantDoc(approveTestTenant))
	})

	t.Run("a steward the declaration cannot reach is skipped", func(t *testing.T) {
		for status, reached := range paReachByStatus {
			t.Run(status, func(t *testing.T) {
				f := newLauncherRolloutFixture(t)
				svc := f.srv.controllerService
				registerOSArchSteward(t, svc, "pa-linux", approveTestTenant, "linux", "amd64")
				registerOSArchSteward(t, svc, "pa-win-gone", approveTestTenant, "windows", "amd64")
				require.NoError(t, svc.UpdateStewardStatus("pa-win-gone", status))
				f.approveLauncherFor("default", lrVersion, "linux", "amd64")

				rec := f.start(tenantBody(approveTestTenant, lrVersion))
				if reached {
					f.requireRefusedNotApproved(rec, "windows/amd64")
					return
				}
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			})
		}
	})

	// With no reached steward of known platform, the launcher must be approved in
	// the namespace of every tenant holding a reached steward: an unreachable
	// steward adds no namespace.
	t.Run("a steward the declaration cannot reach adds no namespace", func(t *testing.T) {
		for status, reached := range paReachByStatus {
			t.Run(status, func(t *testing.T) {
				f := newLauncherRolloutFixture(t)
				f.withTenantTree()
				svc := f.srv.controllerService
				registerOSArchSteward(t, svc, "pa-sub-win", pcChildTenant, "windows", "amd64")
				require.NoError(t, svc.UpdateStewardStatus("pa-sub-win", status))
				f.approveLauncherFor(approveTestTenant, lrVersion, "linux", "amd64")

				rec := f.start(tenantBody(approveTestTenant, lrVersion))
				if reached {
					f.requireRefusedNotApproved(rec, "windows/amd64")
					return
				}
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			})
		}
	})

	t.Run("a steward without cpu_arch is skipped", func(t *testing.T) {
		f := newLauncherRolloutFixture(t)
		svc := f.srv.controllerService
		registerOSArchSteward(t, svc, "pa-linux", approveTestTenant, "linux", "amd64")
		registerOSArchSteward(t, svc, "pa-win-no-arch", approveTestTenant, "windows", "")
		f.approveLauncherFor("default", lrVersion, "linux", "amd64")

		rec := f.start(tenantBody(approveTestTenant, lrVersion))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})
}

// paStewardBinaryServer is setupRolloutApprovalServer reading its stewards
// through the controller's own fleet query over a real ControllerService, the
// composition the controller runs with, instead of a seeded attribute map.
// Each of tenantIDs gets one deployment-ring member so a rollout the approval
// check lets through is accepted rather than refused for an empty ring; the
// member reports no platform, so the approval check skips it.
func paStewardBinaryServer(t *testing.T, tenantIDs ...string) (*Server, *testRolloutStore, *service.ControllerService) {
	t.Helper()
	server, rolloutStore := setupRolloutApprovalServer(t, tenantIDs[0], nil)
	svc := service.NewControllerService(logging.NewNoopLogger())
	server.controllerService = svc
	server.fleetQuery = fleet.NewMemoryQuery(&controllerServiceAdapter{svc: svc})
	for _, tenantID := range tenantIDs {
		require.NoError(t, svc.RegisterStewardWithAttributes("pa-bin-ring-"+tenantID, tenantID, "localhost:7100", "online",
			map[string]string{"deployment_ring": "pre-release"}))
	}
	return server, rolloutStore, svc
}

// TestPlatformArch_StewardBinaryRolloutCoverage proves POST /api/v1/rollout's
// per-platform steward-binary approval check covers stewards that report only
// "os" and "cpu_arch", and skips a steward that reported no cpu_arch or that
// the declaration cannot reach (deregistered, revoked). The route takes a
// tenant, not a steward: a tenant holding only the Windows steward is the
// single-steward form.
func TestPlatformArch_StewardBinaryRolloutCoverage(t *testing.T) {
	t.Parallel()
	t.Run("os and cpu_arch stewards need their platform approved", func(t *testing.T) {
		const mixedTenant, winTenant = "tenant-a", "tenant-w"
		server, rolloutStore, svc := paStewardBinaryServer(t, mixedTenant, winTenant)
		registerOSArchSteward(t, svc, "pa-bin-linux", mixedTenant, "linux", "amd64")
		registerOSArchSteward(t, svc, "pa-bin-win", mixedTenant, "windows", "amd64")
		registerOSArchSteward(t, svc, "pa-bin-win-only", winTenant, "windows", "amd64")
		putRolloutBinary(t, server, "default", "linux", "amd64", true)

		refusal := "No approved steward binary for " + rolloutApprovalVersion + " on windows/amd64"
		for _, tenantID := range []string{winTenant, mixedTenant} {
			rec := doStartRollout(server, tenantID, rolloutApprovalVersion)
			require.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", tenantID, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "NOT_APPROVED", tenantID)
			assert.Contains(t, rec.Body.String(), refusal, tenantID)
		}
		assert.Zero(t, rolloutRecords{rolloutStore}.count(), "a refusal creates no rollout")

		putRolloutBinary(t, server, "default", "windows", "amd64", true)
		rec := doStartRollout(server, mixedTenant, rolloutApprovalVersion)
		require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
		waitForRolloutStatus(t, rolloutStore, parseStartRolloutID(t, rec), 10*time.Second)
	})

	t.Run("a steward the declaration cannot reach is skipped", func(t *testing.T) {
		for status, reached := range paReachByStatus {
			t.Run(status, func(t *testing.T) {
				const tenantID = "tenant-a"
				server, rolloutStore, svc := paStewardBinaryServer(t, tenantID)
				registerOSArchSteward(t, svc, "pa-bin-linux", tenantID, "linux", "amd64")
				registerOSArchSteward(t, svc, "pa-bin-win-gone", tenantID, "windows", "amd64")
				require.NoError(t, svc.UpdateStewardStatus("pa-bin-win-gone", status))
				putRolloutBinary(t, server, "default", "linux", "amd64", true)

				rec := doStartRollout(server, tenantID, rolloutApprovalVersion)
				if reached {
					require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
					assert.Contains(t, rec.Body.String(), "No approved steward binary for "+rolloutApprovalVersion+" on windows/amd64")
					return
				}
				require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
				waitForRolloutStatus(t, rolloutStore, parseStartRolloutID(t, rec), 10*time.Second)
			})
		}
	})

	t.Run("a steward without cpu_arch is skipped", func(t *testing.T) {
		const tenantID = "tenant-a"
		server, rolloutStore, svc := paStewardBinaryServer(t, tenantID)
		registerOSArchSteward(t, svc, "pa-bin-linux", tenantID, "linux", "amd64")
		registerOSArchSteward(t, svc, "pa-bin-win-no-arch", tenantID, "windows", "")
		putRolloutBinary(t, server, "default", "linux", "amd64", true)

		rec := doStartRollout(server, tenantID, rolloutApprovalVersion)
		require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
		waitForRolloutStatus(t, rolloutStore, parseStartRolloutID(t, rec), 10*time.Second)
	})
}
