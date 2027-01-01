// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/pkg/session"
	blob "github.com/cfgis/cfgms/pkg/storage/interfaces/blob"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

const (
	lrSteward      = "lr-steward-1"
	lrOtherSteward = "lr-steward-other"
	lrOtherTenant  = "tenant-b"
	lrVersion      = "v1.5.0"
	lrOlderVersion = "v1.4.0"
	lrPath         = "/api/v1/launcher-rollout"
)

// launcherRolloutFixture serves the launcher rollout routes behind the real
// requirePermission middleware on a real server: the real config service and config
// store, blob store, approval store, command store and audit manager. Launchers are
// published and approved through the real routes.
type launcherRolloutFixture struct {
	*launcherFixture
	commands business.CommandStore
}

func newLauncherRolloutFixture(t *testing.T) *launcherRolloutFixture {
	t.Helper()
	f := launcherRolloutFixtureOn(newLauncherFixture(t))
	f.commands = pkgtesting.SetupTestStorage(t).GetCommandStore()
	f.srv.SetCommandStore(f.commands)
	// Tenant-level deliveries run in the background; let them finish before the
	// command store's directory is removed.
	t.Cleanup(f.srv.configDeliveryWG.Wait)
	require.NoError(t, f.srv.controllerService.RegisterSteward(lrSteward, approveTestTenant, "localhost:7000", "online"))
	require.NoError(t, f.srv.controllerService.RegisterSteward(lrOtherSteward, lrOtherTenant, "localhost:7001", "online"))
	return f
}

// launcherRolloutFixtureOn registers the launcher rollout routes on lf's router.
func launcherRolloutFixtureOn(lf *launcherFixture) *launcherRolloutFixture {
	registerLauncherRolloutRoutes(lf.srv, lf.router.PathPrefix("/api/v1").Subrouter())
	return &launcherRolloutFixture{launcherFixture: lf}
}

// publishLauncherOnly publishes a signed launcher of version for linux/amd64 under the
// test tenant and returns its SHA-256; approveLauncherVersion also approves it.
func (f *launcherRolloutFixture) publishLauncherOnly(version string) string {
	f.t.Helper()
	content := []byte("launcher bytes " + version)
	rec := f.publishLauncher(version, "linux", "amd64", content, f.fix.signLauncher(content, version, "linux", "amd64"), false)
	require.Equal(f.t, http.StatusOK, rec.Code, rec.Body.String())
	return hexSHA256(content)
}

func (f *launcherRolloutFixture) approveLauncherVersion(version string) {
	f.t.Helper()
	sha := f.publishLauncherOnly(version)
	rec := f.approveLauncher(approverPrincipal("alice"), version, "linux", "amd64", sha)
	require.Equal(f.t, http.StatusOK, rec.Code, rec.Body.String())
}

// lrDispatcher is a person with the dispatch and read permissions in the test tenant.
func lrDispatcher() *Principal {
	return &Principal{
		ID: "lr-admin", Assurance: session.AssuranceStrong, TenantID: approveTestTenant,
		Permissions: []string{"installer:dispatch:steward", "installer:read"},
	}
}

// do serves one request through the real router as p, with a bound presence token for
// installer:dispatch:steward when tap is set.
func (f *launcherRolloutFixture) do(p *Principal, method, path, body string, tap bool) *httptest.ResponseRecorder {
	f.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req = withPrincipal(req, p)
	if tap {
		req.Header.Set(presenceTokenHeader, mintPresenceTokenFor(f.t, f.srv, p.ID, req, "installer:dispatch:steward"))
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func (f *launcherRolloutFixture) start(body string) *httptest.ResponseRecorder {
	return f.do(lrDispatcher(), http.MethodPost, lrPath, body, true)
}

func (f *launcherRolloutFixture) halt(body string) *httptest.ResponseRecorder {
	return f.do(lrDispatcher(), http.MethodPost, lrPath+"/halt", body, false)
}

func (f *launcherRolloutFixture) rollback(body string) *httptest.ResponseRecorder {
	return f.do(lrDispatcher(), http.MethodPost, lrPath+"/rollback", body, false)
}

func stewardBody(version string) string {
	if version == "" {
		return `{"steward_id":"` + lrSteward + `"}`
	}
	return `{"steward_id":"` + lrSteward + `","version":"` + version + `"}`
}

func tenantBody(tenant, version string) string {
	if version == "" {
		return `{"tenant_id":"` + tenant + `"}`
	}
	return `{"tenant_id":"` + tenant + `","version":"` + version + `"}`
}

// storedLevelConfig reads the document stored under key straight from the config store;
// nil when there is none.
func storedLevelConfig(t *testing.T, srv *Server, key *cfgconfig.ConfigKey) *stewardtypes.StewardConfig {
	t.Helper()
	entry, err := srv.configService.GetConfigStore().GetConfig(context.Background(), key)
	if err != nil {
		require.ErrorIs(t, err, cfgconfig.ErrConfigNotFound)
		return nil
	}
	var cfg stewardtypes.StewardConfig
	require.NoError(t, yaml.Unmarshal(entry.Data, &cfg))
	return &cfg
}

func (f *launcherRolloutFixture) stewardDoc() *stewardtypes.StewardConfig {
	return storedLevelConfig(f.t, f.srv, stewardLevelConfigKey(approveTestTenant, lrSteward))
}

func (f *launcherRolloutFixture) tenantDoc(tenant string) *stewardtypes.StewardConfig {
	f.t.Helper()
	key, err := f.srv.rebootWindowTenantConfigKey(context.Background(), tenant)
	require.NoError(f.t, err)
	return storedLevelConfig(f.t, f.srv, key)
}

// seedLevelConfig stores cfg under key in the real config store.
func seedLevelConfig(t *testing.T, srv *Server, key *cfgconfig.ConfigKey, cfg *stewardtypes.StewardConfig) {
	t.Helper()
	data, err := yaml.Marshal(cfg)
	require.NoError(t, err)
	require.NoError(t, srv.configService.GetConfigStore().StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
		Key: key, Data: data, Format: cfgconfig.ConfigFormatYAML,
	}))
}

// seedStewardDeclaration stores a launcher declaration of version on the test steward's
// own document directly in the real config store.
func (f *launcherRolloutFixture) seedStewardDeclaration(version string) {
	f.t.Helper()
	cfg := &stewardtypes.StewardConfig{}
	cfg.Steward.Upgrade.DesiredLauncherVersion = version
	seedLevelConfig(f.t, f.srv, stewardLevelConfigKey(approveTestTenant, lrSteward), cfg)
}

func decodeLauncherRollout(t *testing.T, rec *httptest.ResponseRecorder) launcherRolloutResponse {
	t.Helper()
	var env struct {
		Data launcherRolloutResponse `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &env), rec.Body.String())
	return env.Data
}

func TestLauncherRollout_WritesNeedDispatchPermission(t *testing.T) {
	f := newLauncherRolloutFixture(t)
	f.approveLauncherVersion(lrVersion)
	reader := &Principal{ID: "lr-reader", Assurance: session.AssuranceStrong, TenantID: approveTestTenant,
		Permissions: []string{"installer:read"}}

	for _, path := range []string{lrPath, lrPath + "/halt", lrPath + "/rollback"} {
		rec := f.do(reader, http.MethodPost, path, stewardBody(lrVersion), false)
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", path, rec.Body.String())
	}
	assert.Nil(t, f.stewardDoc(), "a refused write stores nothing")

	rec := f.do(reader, http.MethodGet, lrPath+"?steward_id="+lrSteward, "", false)
	assert.Equal(t, http.StatusOK, rec.Code, "installer:read reads the declaration: %s", rec.Body.String())

	noRead := &Principal{ID: "lr-none", Assurance: session.AssuranceStrong, TenantID: approveTestTenant}
	rec = f.do(noRead, http.MethodGet, lrPath+"?steward_id="+lrSteward, "", false)
	assert.Equal(t, http.StatusForbidden, rec.Code)
}

func TestLauncherRollout_StartNeedsTapForPerson(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	f.approveLauncherVersion(lrVersion)

	rec := f.do(lrDispatcher(), http.MethodPost, lrPath, stewardBody(lrVersion), false)
	assertPresenceChallenge(t, rec, "installer:dispatch:steward")
	assert.Nil(t, f.stewardDoc(), "nothing is stored without the tap")

	rec = f.do(lrDispatcher(), http.MethodPost, lrPath, stewardBody(lrVersion), true)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestLauncherRollout_HaltAndRollbackNeedNoTap(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	f.approveLauncherVersion(lrOlderVersion)
	f.seedStewardDeclaration(lrVersion)

	rec := f.do(lrDispatcher(), http.MethodPost, lrPath+"/rollback", stewardBody(lrOlderVersion), false)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = f.do(lrDispatcher(), http.MethodPost, lrPath+"/halt", stewardBody(""), false)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

func TestLauncherRollout_StartStoresDeclarationAtStewardLevel(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	f.approveLauncherVersion(lrVersion)
	reboot := &stewardtypes.StewardConfig{}
	reboot.Steward.Upgrade.AllowDowngrade = true
	reboot.Steward.Upgrade.DesiredVersion = "v0.9.0"
	reboot.Steward.TenantDefaultTimezone = "Europe/Paris"
	seedLevelConfig(t, f.srv, stewardLevelConfigKey(approveTestTenant, lrSteward), reboot)

	rec := f.start(stewardBody(lrVersion))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, launcherRolloutResponse{StewardID: lrSteward, Version: lrVersion, Declared: true}, decodeLauncherRollout(t, rec))

	doc := f.stewardDoc()
	require.NotNil(t, doc)
	assert.Equal(t, lrVersion, doc.Steward.Upgrade.DesiredLauncherVersion)
	assert.False(t, doc.Steward.Upgrade.AllowLauncherDowngrade)
	assert.True(t, doc.Steward.Upgrade.AllowDowngrade, "the steward binary's own downgrade setting is untouched")
	assert.Equal(t, "v0.9.0", doc.Steward.Upgrade.DesiredVersion, "other fields at the level are kept")
	assert.Equal(t, "Europe/Paris", doc.Steward.TenantDefaultTimezone, "other fields at the level are kept")

	rec = f.do(lrDispatcher(), http.MethodGet, lrPath+"?steward_id="+lrSteward, "", false)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, launcherRolloutResponse{StewardID: lrSteward, Version: lrVersion, Declared: true}, decodeLauncherRollout(t, rec))
}

func TestLauncherRollout_RollbackAuthorizesLauncherDowngradeOnly(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	f.approveLauncherVersion(lrVersion)
	f.approveLauncherVersion(lrOlderVersion)
	require.Equal(t, http.StatusOK, f.start(stewardBody(lrVersion)).Code)

	rec := f.rollback(stewardBody(lrOlderVersion))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, launcherRolloutResponse{StewardID: lrSteward, Version: lrOlderVersion, AllowDowngrade: true, Declared: true},
		decodeLauncherRollout(t, rec))

	doc := f.stewardDoc()
	require.NotNil(t, doc)
	assert.Equal(t, lrOlderVersion, doc.Steward.Upgrade.DesiredLauncherVersion)
	assert.True(t, doc.Steward.Upgrade.AllowLauncherDowngrade)
	assert.False(t, doc.Steward.Upgrade.AllowDowngrade, "allow_downgrade is never set by a launcher rollback")

	// A new start clears the downgrade authorization again.
	require.Equal(t, http.StatusOK, f.start(stewardBody(lrVersion)).Code)
	assert.False(t, f.stewardDoc().Steward.Upgrade.AllowLauncherDowngrade)
}

// A rollback is only a rollback: the level must already declare a launcher and the
// requested version must be strictly older than it. Anything else is refused with 409
// and must go through start (tap and unattended-rollouts gate); nothing is stored.
func TestLauncherRollout_RollbackOnlyToAnOlderVersionThanDeclared(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	const newer = "v1.6.0"
	for _, v := range []string{lrVersion, lrOlderVersion, newer, "v1.5.0-rc.1"} {
		f.approveLauncherVersion(v)
	}

	rec := f.rollback(stewardBody(lrOlderVersion))
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "NO_LAUNCHER_DECLARATION")
	assert.Nil(t, f.stewardDoc(), "a refused rollback stores nothing")

	rec = f.rollback(tenantBody(approveTestTenant, lrOlderVersion))
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "NO_LAUNCHER_DECLARATION")

	f.seedStewardDeclaration(lrVersion)
	for _, v := range []string{lrVersion, newer} {
		rec = f.rollback(stewardBody(v))
		assert.Equal(t, http.StatusConflict, rec.Code, "%s: %s", v, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "ROLLBACK_NOT_OLDER", v)
		assert.Contains(t, rec.Body.String(), "/api/v1/launcher-rollout", "the refusal points to start")
		doc := f.stewardDoc()
		require.NotNil(t, doc)
		assert.Equal(t, lrVersion, doc.Steward.Upgrade.DesiredLauncherVersion, "%s: nothing is stored", v)
		assert.False(t, doc.Steward.Upgrade.AllowLauncherDowngrade)
	}
	assert.Empty(t, auditEntriesByAction(t, f.srv, auditLauncherRolledBack), "a refused rollback is not audited as one")

	// A pre-release of the declared version is older under semantic versioning.
	rec = f.rollback(stewardBody("v1.5.0-rc.1"))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	rec = f.rollback(stewardBody(lrOlderVersion))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, lrOlderVersion, f.stewardDoc().Steward.Upgrade.DesiredLauncherVersion)
}

func TestLauncherRollout_HaltRemovesDeclarationAndKeepsOtherFields(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	f.approveLauncherVersion(lrOlderVersion)
	seed := &stewardtypes.StewardConfig{}
	seed.Steward.Upgrade.DesiredVersion = "v0.9.0"
	seed.Steward.Upgrade.DesiredLauncherVersion = lrVersion
	seedLevelConfig(t, f.srv, stewardLevelConfigKey(approveTestTenant, lrSteward), seed)
	require.Equal(t, http.StatusOK, f.rollback(stewardBody(lrOlderVersion)).Code)

	rec := f.halt(stewardBody(""))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, launcherRolloutResponse{StewardID: lrSteward}, decodeLauncherRollout(t, rec))

	doc := f.stewardDoc()
	require.NotNil(t, doc)
	assert.Empty(t, doc.Steward.Upgrade.DesiredLauncherVersion)
	assert.False(t, doc.Steward.Upgrade.AllowLauncherDowngrade)
	assert.Equal(t, "v0.9.0", doc.Steward.Upgrade.DesiredVersion)

	// Halting with nothing declared is a no-op that still answers 200.
	rec = f.halt(stewardBody(""))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.False(t, decodeLauncherRollout(t, rec).Declared)
}

func TestLauncherRollout_TenantLevelDeclaration(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	f.approveLauncherVersion(lrVersion)
	f.approveLauncherVersion(lrOlderVersion)
	seed := &stewardtypes.StewardConfig{}
	seed.Steward.TenantDefaultTimezone = "America/New_York"
	key, err := f.srv.rebootWindowTenantConfigKey(context.Background(), approveTestTenant)
	require.NoError(t, err)
	seedLevelConfig(t, f.srv, key, seed)

	rec := f.start(tenantBody(approveTestTenant, lrVersion))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, launcherRolloutResponse{TenantID: approveTestTenant, Version: lrVersion, Declared: true}, decodeLauncherRollout(t, rec))
	doc := f.tenantDoc(approveTestTenant)
	require.NotNil(t, doc)
	assert.Equal(t, lrVersion, doc.Steward.Upgrade.DesiredLauncherVersion)
	assert.Equal(t, "America/New_York", doc.Steward.TenantDefaultTimezone)
	assert.Nil(t, f.stewardDoc(), "a tenant write does not touch the steward's own document")

	// GET reads the level: the steward inherits the tenant value but declares nothing.
	rec = f.do(lrDispatcher(), http.MethodGet, lrPath+"?steward_id="+lrSteward, "", false)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, launcherRolloutResponse{StewardID: lrSteward}, decodeLauncherRollout(t, rec))
	rec = f.do(lrDispatcher(), http.MethodGet, lrPath+"?tenant_id="+approveTestTenant, "", false)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, launcherRolloutResponse{TenantID: approveTestTenant, Version: lrVersion, Declared: true}, decodeLauncherRollout(t, rec))

	rec = f.rollback(tenantBody(approveTestTenant, lrOlderVersion))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.True(t, f.tenantDoc(approveTestTenant).Steward.Upgrade.AllowLauncherDowngrade)

	rec = f.halt(tenantBody(approveTestTenant, ""))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	doc = f.tenantDoc(approveTestTenant)
	assert.Empty(t, doc.Steward.Upgrade.DesiredLauncherVersion)
	assert.False(t, doc.Steward.Upgrade.AllowLauncherDowngrade)
	assert.Equal(t, "America/New_York", doc.Steward.TenantDefaultTimezone)
}

func TestLauncherRollout_RefusesUnapprovedOrUnknownVersion(t *testing.T) {
	f := newLauncherRolloutFixture(t)
	f.publishLauncherOnly(lrVersion) // published, never approved

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"start unapproved":    f.start(stewardBody(lrVersion)),
		"rollback unapproved": f.rollback(stewardBody(lrVersion)),
		"start unknown":       f.start(stewardBody("v9.9.9")),
		"rollback unknown":    f.rollback(stewardBody("v9.9.9")),
	} {
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "NOT_APPROVED", name)
	}
	assert.Nil(t, f.stewardDoc(), "nothing is declared for an unapproved launcher")
}

func TestLauncherRollout_ApprovedStewardBinaryDoesNotCoverLauncher(t *testing.T) {
	f := newLauncherRolloutFixture(t)
	sha := f.publish(lrVersion, "linux", "amd64", []byte("steward binary"), false)
	require.Equal(t, http.StatusOK, f.approveHash(approverPrincipal("alice"), lrVersion, "linux", "amd64", sha).Code)

	rec := f.start(stewardBody(lrVersion))
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "NOT_APPROVED")
}

// approveLauncherIn stores a launcher of version for linux/amd64 in blob namespace ns and
// approves it there for its SHA-256, as the publish and approve routes leave it.
func (f *launcherRolloutFixture) approveLauncherIn(ns, version string) {
	f.t.Helper()
	content := []byte("launcher " + ns + " " + version)
	require.NoError(f.t, f.srv.blobStore.PutBlob(context.Background(),
		launcherKind.blobKey(ns, version, "linux", "amd64"), strings.NewReader(string(content)),
		blob.BlobMeta{ContentType: "application/octet-stream"}))
	_, err := f.srv.approveBinaryArtifact(context.Background(), launcherKind, ns, version, "linux", "amd64",
		hexSHA256(content), "approver")
	require.NoError(f.t, err)
}

// A tenant-level declaration reaches stewards in descendant tenants, which fetch the
// launcher from their own tenant's namespace and then default. It is accepted only when
// the version is approved in default, or in the namespace of the target tenant and of
// every subtree tenant with a registered steward.
func TestLauncherRollout_TenantWriteNeedsApprovalCoveringTheSubtree(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	ctx := context.Background()
	if _, err := f.srv.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: approveTestTenant, ParentID: testRootTenantID}); err != nil {
		require.ErrorIs(t, err, tenant.ErrTenantExists)
	}
	const childTenant, emptyChild = "tenant-a-sub", "tenant-a-empty"
	for _, id := range []string{childTenant, emptyChild} {
		_, err := f.srv.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: id, ParentID: approveTestTenant})
		require.NoError(t, err)
	}
	require.NoError(t, f.srv.controllerService.RegisterSteward("lr-steward-sub", childTenant, "localhost:7004", "online"))

	// Approved only in the target tenant's namespace: the child tenant's steward could
	// not fetch it.
	f.approveLauncherIn(approveTestTenant, lrVersion)
	rec := f.start(tenantBody(approveTestTenant, lrVersion))
	assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "NOT_APPROVED")
	assert.NotContains(t, rec.Body.String(), childTenant, "the refusal names no tenant")
	assert.Nil(t, f.tenantDoc(approveTestTenant))

	// A steward-level write needs only the steward's own namespace (or default).
	require.Equal(t, http.StatusOK, f.start(stewardBody(lrVersion)).Code)

	// Approved in the child's namespace too: every tenant with a steward is covered; the
	// child tenant with no steward does not need it.
	f.approveLauncherIn(childTenant, lrVersion)
	rec = f.start(tenantBody(approveTestTenant, lrVersion))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// Approved in default alone covers every tenant.
	const defaultOnly = "v1.7.0"
	f.approveLauncherIn("default", defaultOnly)
	rec = f.start(tenantBody(approveTestTenant, defaultOnly))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// The approval coverage of a tenant-level declaration needs the tenant subtree. When the
// walk fails, the coverage is unknown: the check refuses with 503 rather than narrowing
// the subtree to the target tenant. The walk fails for real here: the server's tenant
// manager reads a real SQLite tenant store that has been closed.
func TestLauncherRollout_ApprovalCoverageFailsClosedWhenTheTenantWalkFails(t *testing.T) {
	f := newLauncherRolloutFixture(t)
	f.approveLauncherIn(approveTestTenant, lrVersion) // covers the target tenant only
	target := launcherRolloutTarget{tenantID: approveTestTenant}

	call := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, lrPath, nil)
		f.srv.refuseUnapprovedLauncher(rec, req, target, lrVersion)
		return rec
	}
	rec := call()
	require.Equal(t, http.StatusOK, rec.Code, "with a working walk the target tenant's approval covers it: %s", rec.Body.String())

	sm := pkgtesting.SetupTestStorage(t)
	f.srv.tenantManager = tenant.NewManager(tenant.NewStorageAdapter(sm.GetTenantStore()), nil)
	require.NoError(t, sm.Close())

	rec = call()
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "APPROVAL_UNAVAILABLE")
	assert.NotContains(t, rec.Body.String(), "sql", "no internal detail")
	assert.NotContains(t, rec.Body.String(), "closed", "no internal detail")
}

func TestLauncherRollout_InvalidTenantID(t *testing.T) {
	f := newLauncherRolloutFixture(t)
	f.approveLauncherVersion(lrVersion)
	for _, id := range []string{"../tenant-a", "tenant a", "tenant-a//x", "tenant-a/", "tenant-a;x"} {
		for name, rec := range map[string]*httptest.ResponseRecorder{
			"read":     f.do(lrDispatcher(), http.MethodGet, lrPath+"?tenant_id="+url.QueryEscape(id), "", false),
			"start":    f.start(tenantBody(id, lrVersion)),
			"halt":     f.halt(tenantBody(id, "")),
			"rollback": f.rollback(tenantBody(id, lrOlderVersion)),
		} {
			assert.Equal(t, http.StatusBadRequest, rec.Code, "%s %q: %s", name, id, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "INVALID_TENANT_ID", "%s %q", name, id)
		}
	}
}

func TestLauncherRollout_InvalidVersion(t *testing.T) {
	f := newLauncherRolloutFixture(t)
	for _, v := range []string{"1.5.0", "v1.5", "latest", "v1.5.0;rm"} {
		rec := f.start(stewardBody(v))
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", v, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "INVALID_VERSION")
		rec = f.rollback(stewardBody(v))
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", v, rec.Body.String())
	}
	rec := f.start(stewardBody(""))
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), "MISSING_VERSION")
}

func TestLauncherRollout_ExactlyOneTarget(t *testing.T) {
	f := newLauncherRolloutFixture(t)
	f.approveLauncherVersion(lrVersion)
	both := `{"steward_id":"` + lrSteward + `","tenant_id":"` + approveTestTenant + `","version":"` + lrVersion + `"}`
	neither := `{"version":"` + lrVersion + `"}`

	for _, body := range []string{both, neither} {
		for name, rec := range map[string]*httptest.ResponseRecorder{
			"start":    f.start(body),
			"rollback": f.rollback(body),
			"halt":     f.halt(body),
		} {
			assert.Equal(t, http.StatusBadRequest, rec.Code, "%s %s: %s", name, body, rec.Body.String())
			assert.Contains(t, rec.Body.String(), "INVALID_TARGET")
		}
	}
	for _, q := range []string{"", "?steward_id=" + lrSteward + "&tenant_id=" + approveTestTenant} {
		rec := f.do(lrDispatcher(), http.MethodGet, lrPath+q, "", false)
		assert.Equal(t, http.StatusBadRequest, rec.Code, q)
	}
	assert.Nil(t, f.stewardDoc())
}

func TestLauncherRollout_OutOfScopeTargetsRefused(t *testing.T) {
	f := newLauncherRolloutFixture(t)
	f.approveLauncherVersion(lrVersion)
	otherSteward := `{"steward_id":"` + lrOtherSteward + `","version":"` + lrVersion + `"}`
	otherTenant := tenantBody(lrOtherTenant, lrVersion)

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"start steward":    f.start(otherSteward),
		"rollback steward": f.rollback(otherSteward),
		"halt steward":     f.halt(`{"steward_id":"` + lrOtherSteward + `"}`),
		"get steward":      f.do(lrDispatcher(), http.MethodGet, lrPath+"?steward_id="+lrOtherSteward, "", false),
	} {
		assert.Equal(t, http.StatusNotFound, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "STEWARD_NOT_FOUND", name)
	}
	assert.Nil(t, storedLevelConfig(t, f.srv, stewardLevelConfigKey(lrOtherTenant, lrOtherSteward)))

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"start tenant":    f.start(otherTenant),
		"rollback tenant": f.rollback(otherTenant),
		"halt tenant":     f.halt(tenantBody(lrOtherTenant, "")),
	} {
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "CROSS_TENANT", name)
	}
	assert.Nil(t, f.tenantDoc(lrOtherTenant))
	rec := f.do(lrDispatcher(), http.MethodGet, lrPath+"?tenant_id="+lrOtherTenant, "", false)
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())

	rec = f.start(`{"steward_id":"no-such-steward","version":"` + lrVersion + `"}`)
	assert.Equal(t, http.StatusNotFound, rec.Code)
}

func TestLauncherRollout_StewardWriteTriggersConfigDelivery(t *testing.T) {
	f := newLauncherRolloutFixture(t)
	f.approveLauncherVersion(lrVersion)

	require.Equal(t, http.StatusOK, f.start(stewardBody(lrVersion)).Code)
	require.Equal(t, http.StatusOK, f.halt(stewardBody("")).Code)

	recs, err := f.commands.ListCommandRecords(context.Background(), &business.CommandFilter{StewardID: lrSteward})
	require.NoError(t, err)
	require.Len(t, recs, 2, "one sync_config delivery record per write")
	for _, rec := range recs {
		assert.Equal(t, "sync_config", rec.Type)
		assert.Equal(t, approveTestTenant, rec.TenantID)
		assert.Equal(t, "lr-admin", rec.IssuedBy)
	}

	// A halt with nothing declared writes nothing, so nothing is delivered.
	require.Equal(t, http.StatusOK, f.halt(stewardBody("")).Code)
	recs, err = f.commands.ListCommandRecords(context.Background(), &business.CommandFilter{StewardID: lrSteward})
	require.NoError(t, err)
	assert.Len(t, recs, 2)
}

// A tenant-level write is delivered to every steward in the tenant's subtree: one
// sync_config delivery record per steward in the tenant or a descendant, a lost one
// included, none for a steward outside it or one that is deregistered, revoked,
// quarantined or tampered. The records exist when the write answers.
func TestLauncherRollout_TenantWriteDeliversToSubtreeStewards(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	f.approveLauncherIn("default", lrVersion) // covers the child tenant's steward too
	ctx := context.Background()
	if _, err := f.srv.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: approveTestTenant, ParentID: testRootTenantID}); err != nil {
		require.ErrorIs(t, err, tenant.ErrTenantExists)
	}
	const childTenant = "tenant-a-child"
	_, err := f.srv.tenantManager.CreateTenant(ctx, &tenant.TenantRequest{ID: childTenant, ParentID: approveTestTenant})
	require.NoError(t, err)
	const childSteward, lostSteward = "lr-steward-child", "lr-steward-lost"
	require.NoError(t, f.srv.controllerService.RegisterSteward(childSteward, childTenant, "localhost:7002", "online"))
	require.NoError(t, f.srv.controllerService.RegisterSteward(lostSteward, approveTestTenant, "localhost:7003", "lost"))

	skipped := []string{"deregistered", "revoked", "quarantined", "tampered"}
	for _, status := range skipped {
		require.NoError(t, f.srv.controllerService.RegisterSteward("lr-steward-"+status, approveTestTenant, "localhost:7004", status))
	}

	require.Equal(t, http.StatusOK, f.start(tenantBody(approveTestTenant, lrVersion)).Code)

	delivered := f.deliveredTo
	for stewardID, tenantID := range map[string]string{
		lrSteward: approveTestTenant, childSteward: childTenant, lostSteward: approveTestTenant,
	} {
		recs := delivered(stewardID)
		require.Len(t, recs, 1, "steward %s gets one delivery", stewardID)
		assert.Equal(t, "sync_config", recs[0].Type)
		assert.Equal(t, tenantID, recs[0].TenantID, "the record is in the steward's own tenant")
		assert.Equal(t, "lr-admin", recs[0].IssuedBy)
	}
	assert.Empty(t, delivered(lrOtherSteward), "a steward outside the tenant gets nothing")
	for _, status := range skipped {
		assert.Empty(t, delivered("lr-steward-"+status), "a %s steward gets nothing", status)
	}

	// Halt delivers again; a halt that changes nothing delivers nothing.
	require.Equal(t, http.StatusOK, f.halt(tenantBody(approveTestTenant, "")).Code)
	require.Equal(t, http.StatusOK, f.halt(tenantBody(approveTestTenant, "")).Code)
	f.srv.configDeliveryWG.Wait()
	assert.Len(t, delivered(lrSteward), 2)
	assert.Len(t, delivered(childSteward), 2)
	assert.Len(t, delivered(lostSteward), 2)
	assert.Empty(t, delivered(lrOtherSteward))
}

// A shutdown that stops the background deliveries of a tenant-level write leaves every
// steward's delivery pending, so each gets its config sync when it reconnects.
func TestLauncherRollout_TenantWriteAtShutdownLeavesDeliveriesPending(t *testing.T) {
	f := newLauncherRolloutFixture(t)
	f.approveLauncherVersion(lrVersion)
	f.srv.shutdownCancel()

	require.Equal(t, http.StatusOK, f.start(tenantBody(approveTestTenant, lrVersion)).Code)
	f.srv.configDeliveryWG.Wait()
	recs := f.deliveredTo(lrSteward)
	require.Len(t, recs, 1)
	assert.Equal(t, business.DeliveryStatusPending, recs[0].DeliveryStatus)
}

// deliveredTo returns the config delivery records of stewardID.
func (f *launcherRolloutFixture) deliveredTo(stewardID string) []*business.CommandRecord {
	f.t.Helper()
	recs, err := f.commands.ListCommandRecords(context.Background(), &business.CommandFilter{StewardID: stewardID})
	require.NoError(f.t, err)
	return recs
}

// awaitDeliveries waits, bounded, until each steward has the given number of delivery
// records.
func (f *launcherRolloutFixture) awaitDeliveries(want map[string]int) {
	f.t.Helper()
	require.Eventually(f.t, func() bool {
		for stewardID, n := range want {
			if len(f.deliveredTo(stewardID)) != n {
				return false
			}
		}
		return true
	}, 10*time.Second, 20*time.Millisecond, "deliveries %v", want)
}

// A write that does not change the stored declaration is a no-op: 200, nothing stored,
// no audit and no delivery.
func TestLauncherRollout_UnchangedDeclarationIsANoOp(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	f.approveLauncherVersion(lrVersion)

	require.Equal(t, http.StatusOK, f.start(stewardBody(lrVersion)).Code)
	key := stewardLevelConfigKey(approveTestTenant, lrSteward)
	before, err := f.srv.rebootWindowConfigStore().GetConfig(context.Background(), key)
	require.NoError(t, err)

	rec := f.start(stewardBody(lrVersion))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, launcherRolloutResponse{StewardID: lrSteward, Version: lrVersion, Declared: true}, decodeLauncherRollout(t, rec))

	after, err := f.srv.rebootWindowConfigStore().GetConfig(context.Background(), key)
	require.NoError(t, err)
	assert.Equal(t, before.UpdatedAt, after.UpdatedAt, "nothing is stored")
	assert.Len(t, f.deliveredTo(lrSteward), 1, "nothing is delivered")
	assert.Len(t, auditEntriesByAction(t, f.srv, auditLauncherRolloutStarted), 1, "nothing is audited")

	// The same for a tenant-level declaration.
	require.Equal(t, http.StatusOK, f.start(tenantBody(approveTestTenant, lrVersion)).Code)
	f.awaitDeliveries(map[string]int{lrSteward: 2})
	require.Equal(t, http.StatusOK, f.start(tenantBody(approveTestTenant, lrVersion)).Code)
	f.srv.configDeliveryWG.Wait()
	assert.Len(t, f.deliveredTo(lrSteward), 2)
	assert.Len(t, auditEntriesByAction(t, f.srv, auditLauncherRolloutStarted), 2)
}

func TestLauncherRollout_WritesAreAudited(t *testing.T) {
	t.Parallel()
	f := newLauncherRolloutFixture(t)
	f.approveLauncherVersion(lrVersion)
	f.approveLauncherVersion(lrOlderVersion)

	tenantKey, err := f.srv.rebootWindowTenantConfigKey(context.Background(), approveTestTenant)
	require.NoError(t, err)
	tenantSeed := &stewardtypes.StewardConfig{}
	tenantSeed.Steward.Upgrade.DesiredLauncherVersion = lrVersion
	seedLevelConfig(t, f.srv, tenantKey, tenantSeed)

	require.Equal(t, http.StatusOK, f.start(stewardBody(lrVersion)).Code)
	require.Equal(t, http.StatusOK, f.rollback(tenantBody(approveTestTenant, lrOlderVersion)).Code)
	require.Equal(t, http.StatusOK, f.halt(stewardBody("")).Code)

	started := auditEntriesByAction(t, f.srv, auditLauncherRolloutStarted)
	require.Len(t, started, 1)
	assert.Equal(t, approveTestTenant, started[0].TenantID)
	assert.Equal(t, "steward/"+lrSteward, started[0].ResourceID)
	assert.Equal(t, lrVersion, started[0].Details["version"])
	assert.Equal(t, lrSteward, started[0].Details["steward_id"])
	assert.Equal(t, "lr-admin", started[0].Details["principal"])
	assert.Equal(t, false, started[0].Details["allow_launcher_downgrade"])

	rolledBack := auditEntriesByAction(t, f.srv, auditLauncherRolledBack)
	require.Len(t, rolledBack, 1)
	assert.Equal(t, "tenant/"+approveTestTenant, rolledBack[0].ResourceID)
	assert.Equal(t, lrOlderVersion, rolledBack[0].Details["version"])
	assert.Equal(t, lrVersion, rolledBack[0].Details["previous_version"], "a rollback records the version it replaced")
	assert.Equal(t, true, rolledBack[0].Details["allow_launcher_downgrade"])
	assert.Equal(t, "tenant", rolledBack[0].Details["target_kind"])

	halted := auditEntriesByAction(t, f.srv, auditLauncherRolloutHalted)
	require.Len(t, halted, 1)
	assert.Equal(t, lrVersion, halted[0].Details["removed_version"])

	for _, kind := range []string{auditLauncherRolloutStarted, auditLauncherRolledBack, auditLauncherRolloutHalted} {
		assert.Len(t, auditEntriesByAction(t, f.srv, markerActionPrefix+kind), 1, "marker row for %s", kind)
	}
}

func TestLauncherRollout_InvalidBody(t *testing.T) {
	f := newLauncherRolloutFixture(t)
	for _, body := range []string{"", "not json", `{"steward_id":"` + lrSteward + `","version":"` + lrVersion + `","allow_downgrade":true}`} {
		rec := f.start(body)
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%q: %s", body, rec.Body.String())
		assert.Contains(t, rec.Body.String(), "INVALID_BODY")
	}
}

// The scoped rollout credential may start a launcher rollout only while the cell's
// unattended-rollouts setting is on; it can halt and roll back either way. Keys are
// minted by the real routes and presented as X-API-Key to the real router.
func TestLauncherRollout_RolloutCredentialGate(t *testing.T) {
	t.Parallel()
	f := newGateFixture(t)
	wireTestStewardBinaryApprovalStore(t, f.srv)
	require.NoError(t, f.srv.controllerService.RegisterSteward(gateTestSteward, rolloutCredTestTenant, "localhost:7000", "online"))
	for _, v := range []string{gateTestVersion, gateRollbackVer} {
		// The launcher bytes are stored under the gate tenant and approved for their
		// SHA-256, as the publish and approve routes leave them.
		content := []byte("gate launcher " + v)
		require.NoError(t, f.srv.blobStore.PutBlob(context.Background(),
			launcherKind.blobKey(rolloutCredTestTenant, v, "linux", "amd64"), strings.NewReader(string(content)),
			blob.BlobMeta{ContentType: "application/octet-stream"}))
		_, err := f.srv.approveBinaryArtifact(context.Background(), launcherKind, rolloutCredTestTenant, v, "linux", "amd64",
			hexSHA256(content), "approver")
		require.NoError(t, err)
	}
	key := f.rolloutKey()
	stewardKey := stewardLevelConfigKey(rolloutCredTestTenant, gateTestSteward)
	body := func(v string) string { return `{"steward_id":"` + gateTestSteward + `","version":"` + v + `"}` }

	f.setEnabled(t, false)
	rec := f.callWithKey(f.srv.router, http.MethodPost, lrPath, key, body(gateTestVersion))
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "UNATTENDED_ROLLOUTS_DISABLED")
	assert.Nil(t, storedLevelConfig(t, f.srv, stewardKey), "a refused start stores nothing")
	refused := auditEntriesByAction(t, f.srv, unattendedRolloutRefusedAction)
	require.NotEmpty(t, refused)
	assert.Equal(t, gateRouteStartLauncher, refused[len(refused)-1].Details["route"])

	declared := &stewardtypes.StewardConfig{}
	declared.Steward.Upgrade.DesiredLauncherVersion = gateTestVersion
	seedLevelConfig(t, f.srv, stewardKey, declared)
	rec = f.callWithKey(f.srv.router, http.MethodPost, lrPath+"/rollback", key, body(gateRollbackVer))
	require.Equal(t, http.StatusOK, rec.Code, "rollback is not gated: %s", rec.Body.String())
	rec = f.callWithKey(f.srv.router, http.MethodPost, lrPath+"/halt", key, `{"steward_id":"`+gateTestSteward+`"}`)
	require.Equal(t, http.StatusOK, rec.Code, "halt is not gated: %s", rec.Body.String())

	f.setEnabled(t, true)
	rec = f.callWithKey(f.srv.router, http.MethodPost, lrPath, key, body(gateTestVersion))
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	doc := storedLevelConfig(t, f.srv, stewardKey)
	require.NotNil(t, doc)
	assert.Equal(t, gateTestVersion, doc.Steward.Upgrade.DesiredLauncherVersion)

	// An ordinary key with the same permissions is not affected by the setting.
	f.setEnabled(t, false)
	generic := f.genericKey([]string{"installer:dispatch:steward"})
	rec = f.callWithKey(f.srv.router, http.MethodPost, lrPath, generic, body(gateTestVersion))
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// A start, a halt and a rollback that name a steward answer 500 when the recorded tenant of
// the steward cannot be read, on a node with an entry for the steward and on one without. The
// stored declaration stays, and nothing is audited or recorded for delivery.
func TestLauncherRollout_RecordedTenantOfTheStewardCannotBeRead(t *testing.T) {
	t.Parallel()
	const noEntry = "lr-steward-without-entry"
	f := newLauncherRolloutFixture(t)
	f.approveLauncherVersion(lrVersion)
	f.approveLauncherVersion(lrOlderVersion)
	records := newTestSQLiteStewardStore(t)
	for _, id := range []string{lrSteward, noEntry} {
		seedSteward(t, records, &business.StewardRecord{ID: id, TenantID: approveTestTenant, Status: business.StewardStatusActive})
		cfg := &stewardtypes.StewardConfig{}
		cfg.Steward.Upgrade.DesiredLauncherVersion = lrVersion
		seedLevelConfig(t, f.srv, stewardLevelConfigKey(approveTestTenant, id), cfg)
	}
	f.srv.SetStewardStore(unreadableStewardStore{StewardStore: records})
	f.srv.controllerService.SetStewardStore(unreadableStewardStore{StewardStore: records})

	for _, id := range []string{lrSteward, noEntry} {
		body := func(version string) string { return strings.ReplaceAll(stewardBody(version), lrSteward, id) }
		for name, rec := range map[string]*httptest.ResponseRecorder{
			"start":    f.start(body(lrOlderVersion)),
			"rollback": f.rollback(body(lrOlderVersion)),
			"halt":     f.halt(body("")),
		} {
			t.Run(name+" "+id, func(t *testing.T) {
				requireErrorCode(t, rec, http.StatusInternalServerError, "INTERNAL_ERROR")
			})
		}
		doc := storedLevelConfig(t, f.srv, stewardLevelConfigKey(approveTestTenant, id))
		require.NotNil(t, doc)
		assert.Equal(t, lrVersion, doc.Steward.Upgrade.DesiredLauncherVersion)
		assert.False(t, doc.Steward.Upgrade.AllowLauncherDowngrade)
		deliveries, err := f.commands.ListCommandsByDevice(context.Background(), id)
		require.NoError(t, err)
		assert.Empty(t, deliveries)
	}
}
