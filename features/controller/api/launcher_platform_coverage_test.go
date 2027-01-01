// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/tenant"
	blob "github.com/cfgis/cfgms/pkg/storage/interfaces/blob"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const (
	pcChildTenant   = "tenant-a-sub"
	pcOutsideTenant = "tenant-z"
)

// approveLauncherFor stores a launcher of version for platform/arch in blob namespace ns
// and approves it there for its SHA-256, as the publish and approve routes leave it.
func (f *launcherRolloutFixture) approveLauncherFor(ns, version, platform, arch string) {
	f.t.Helper()
	content := []byte("launcher " + ns + " " + version + " " + platform + " " + arch)
	require.NoError(f.t, f.srv.blobStore.PutBlob(context.Background(),
		launcherKind.blobKey(ns, version, platform, arch), strings.NewReader(string(content)),
		blob.BlobMeta{ContentType: "application/octet-stream"}))
	_, err := f.srv.approveBinaryArtifact(context.Background(), launcherKind, ns, version, platform, arch,
		hexSHA256(content), "approver")
	require.NoError(f.t, err)
}

// registerSteward registers a steward reporting platform/arch (empty: reports none).
func (f *launcherRolloutFixture) registerSteward(id, tenantID, platform, arch string) {
	f.t.Helper()
	var attrs map[string]string
	if platform != "" || arch != "" {
		attrs = map[string]string{"runtime_os": platform, "runtime_arch": arch}
	}
	require.NoError(f.t, f.srv.controllerService.RegisterStewardWithAttributes(id, tenantID, "localhost:7100", "online", attrs))
}

// withTenantTree creates the target tenant and its child tenant.
func (f *launcherRolloutFixture) withTenantTree() {
	f.t.Helper()
	ctx := context.Background()
	if _, err := f.srv.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: approveTestTenant, ParentID: testRootTenantID}); err != nil {
		require.ErrorIs(f.t, err, tenant.ErrTenantExists)
	}
	_, err := f.srv.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: pcChildTenant, ParentID: approveTestTenant})
	require.NoError(f.t, err)
}

func (f *launcherRolloutFixture) requireRefusedNotApproved(rec *httptest.ResponseRecorder, platformArch string) {
	f.t.Helper()
	require.Equal(f.t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(f.t, rec.Body.String(), "NOT_APPROVED")
	assert.Contains(f.t, rec.Body.String(), "No approved launcher for "+lrVersion+" on "+platformArch)
	assert.NotContains(f.t, rec.Body.String(), approveTestTenant, "the refusal names no tenant")
	assert.NotContains(f.t, rec.Body.String(), pcChildTenant, "the refusal names no tenant")
	assert.Nil(f.t, f.tenantDoc(approveTestTenant), "nothing is stored on a refusal")
	assert.Empty(f.t, auditEntriesByAction(f.t, f.srv, auditLauncherRolloutStarted), "a refusal is not audited")
}

func TestLauncherRollout_TenantDeclarationNeedsEveryPlatformInTheTenant(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	f.registerSteward("pc-linux", approveTestTenant, "linux", "amd64")
	f.registerSteward("pc-win", approveTestTenant, "windows", "amd64")
	f.approveLauncherFor("default", lrVersion, "linux", "amd64")

	f.requireRefusedNotApproved(f.start(tenantBody(approveTestTenant, lrVersion)), "windows/amd64")

	f.approveLauncherFor("default", lrVersion, "windows", "amd64")
	rec := f.start(tenantBody(approveTestTenant, lrVersion))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NotNil(t, f.tenantDoc(approveTestTenant))
	assert.Len(t, auditEntriesByAction(t, f.srv, auditLauncherRolloutStarted), 1)
}

func TestLauncherRollout_TenantDeclarationRefusesAnUncoveredArch(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	f.registerSteward("pc-amd", approveTestTenant, "linux", "amd64")
	f.registerSteward("pc-arm", approveTestTenant, "linux", "arm64")
	f.approveLauncherFor("default", lrVersion, "linux", "amd64")
	f.requireRefusedNotApproved(f.start(tenantBody(approveTestTenant, lrVersion)), "linux/arm64")
}

func TestLauncherRollout_SubtreeStewardsCountAndOutsideStewardsDoNot(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	f.withTenantTree()
	f.registerSteward("pc-linux", approveTestTenant, "linux", "amd64")
	f.registerSteward("pc-sub-win", pcChildTenant, "windows", "amd64")
	f.registerSteward("pc-outside-mac", pcOutsideTenant, "darwin", "arm64")
	f.approveLauncherFor("default", lrVersion, "linux", "amd64")

	// The descendant tenant's windows steward is reached.
	f.requireRefusedNotApproved(f.start(tenantBody(approveTestTenant, lrVersion)), "windows/amd64")

	// The darwin steward outside the subtree is not: windows alone completes coverage.
	f.approveLauncherFor("default", lrVersion, "windows", "amd64")
	rec := f.start(tenantBody(approveTestTenant, lrVersion))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestLauncherRollout_StewardDeclarationNeedsOnlyThatStewardsPlatform(t *testing.T) {
	f := newLauncherRolloutFixture(t)
	f.registerSteward(lrSteward, approveTestTenant, "linux", "amd64")
	f.registerSteward("pc-win", approveTestTenant, "windows", "amd64")
	f.approveLauncherFor("default", lrVersion, "linux", "amd64")

	rec := f.start(stewardBody(lrVersion))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	rec = f.start(`{"steward_id":"pc-win","version":"` + lrVersion + `"}`)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "on windows/amd64")
}

func TestLauncherRollout_TenantNamespaceApprovalCoversItsStewards(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	f.withTenantTree()
	f.registerSteward("pc-linux", approveTestTenant, "linux", "amd64")
	f.registerSteward("pc-sub-linux", pcChildTenant, "linux", "amd64")
	f.approveLauncherFor(approveTestTenant, lrVersion, "linux", "amd64")

	// The child tenant's steward fetches from its own namespace, then default: neither has it.
	f.requireRefusedNotApproved(f.start(tenantBody(approveTestTenant, lrVersion)), "linux/amd64")

	f.approveLauncherFor(pcChildTenant, lrVersion, "linux", "amd64")
	rec := f.start(tenantBody(approveTestTenant, lrVersion))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// "default" alone covers everyone.
	const defaultOnly = "v1.8.0"
	f.approveLauncherFor("default", defaultOnly, "linux", "amd64")
	rec = f.start(tenantBody(approveTestTenant, defaultOnly))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestLauncherRollout_RollbackNeedsTheSameCoverage(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	f.registerSteward("pc-linux", approveTestTenant, "linux", "amd64")
	f.registerSteward("pc-win", approveTestTenant, "windows", "amd64")
	key, err := f.srv.rebootWindowTenantConfigKey(context.Background(), approveTestTenant)
	require.NoError(t, err)
	declared := &stewardtypes.StewardConfig{}
	declared.Steward.Upgrade.DesiredLauncherVersion = lrVersion
	seedLevelConfig(t, f.srv, key, declared)
	f.approveLauncherFor("default", lrOlderVersion, "linux", "amd64")

	rec := f.rollback(tenantBody(approveTestTenant, lrOlderVersion))
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "No approved launcher for "+lrOlderVersion+" on windows/amd64")
	assert.Equal(t, lrVersion, f.tenantDoc(approveTestTenant).Steward.Upgrade.DesiredLauncherVersion)
	assert.Empty(t, auditEntriesByAction(t, f.srv, auditLauncherRolledBack))

	f.approveLauncherFor("default", lrOlderVersion, "windows", "amd64")
	rec = f.rollback(tenantBody(approveTestTenant, lrOlderVersion))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, lrOlderVersion, f.tenantDoc(approveTestTenant).Steward.Upgrade.DesiredLauncherVersion)
}

func TestLauncherRollout_StewardWithoutReportedPlatformIsSkipped(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	f.registerSteward("pc-linux", approveTestTenant, "linux", "amd64")
	f.registerSteward("pc-unknown", approveTestTenant, "", "")
	f.approveLauncherFor("default", lrVersion, "linux", "amd64")
	rec := f.start(tenantBody(approveTestTenant, lrVersion))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestLauncherRollout_NoKnownPlatformKeepsTheApprovedAnywhereRule(t *testing.T) {
	f := newLauncherRolloutFixture(t)
	f.registerSteward("pc-unknown", approveTestTenant, "", "")

	rec := f.start(tenantBody(approveTestTenant, lrVersion))
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "NOT_APPROVED")
	assert.Contains(t, rec.Body.String(), "No approved launcher for "+lrVersion+";")
	assert.Nil(t, f.tenantDoc(approveTestTenant))

	f.approveLauncherFor("default", lrVersion, "windows", "arm64")
	rec = f.start(tenantBody(approveTestTenant, lrVersion))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestLauncherRollout_UnavailableFleetQueryRefusesWith503(t *testing.T) {
	t.Parallel()
	for name, q := range map[string]func(*Server){
		"not configured": func(s *Server) { s.fleetQuery = nil },
		"failing":        func(s *Server) { s.fleetQuery = &failingFleetQuery{} },
	} {
		t.Run(name, func(t *testing.T) {
			f := newLauncherRolloutFixture(t)
			f.approveLauncherFor("default", lrVersion, "linux", "amd64")
			q(f.srv)
			rec := f.start(tenantBody(approveTestTenant, lrVersion))
			require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "FLEET_QUERY_UNAVAILABLE")
			assert.Nil(t, f.tenantDoc(approveTestTenant))
		})
	}
}

// unlistableRecords is the real steward store whose list of records cannot be read.
type unlistableRecords struct{ business.StewardStore }

func (unlistableRecords) ListStewards(context.Context) ([]*business.StewardRecord, error) {
	return nil, errors.New("steward list failed")
}

// The launchers that a steward needs depend on its tenant, so a declaration on a steward needs
// the recorded tenants of the fleet list.
func TestLauncherRollout_StewardTargetNeedsTheRecordedTenants(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	f.approveLauncherFor("default", lrVersion, "linux", "amd64")
	f.srv.controllerService.SetStewardStore(unlistableRecords{newTestSQLiteStewardStore(t)})

	rec := f.start(stewardBody(lrVersion))
	requireErrorCode(t, rec, http.StatusServiceUnavailable, "FLEET_QUERY_UNAVAILABLE")
	assert.Nil(t, f.stewardDoc())

	f.srv.controllerService.SetStewardStore(newTestSQLiteStewardStore(t))
	rec = f.start(stewardBody(lrVersion))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}
