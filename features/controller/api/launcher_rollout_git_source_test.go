// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package api_test

// TestLauncherRolloutGitSource_DeclarationReachesGitTenantSteward runs the launcher
// rollout routes against a whole controller (features/controller/server, built as
// controller --init and the service build it, with its git-capable config source
// router) for a steward whose tenant takes its configuration from a git repository.
// The repository is real and is cloned through go-git with the real git upload-pack,
// served for the tenant's https URL by testutil.InstallLocalGitHTTPS. The repository
// sets launcher fields itself; the routes write the declaration into the controller's
// own config store. The configuration checked is what the controller's configuration
// service serves the steward on a config sync (GetConfiguration, with the context the
// data-plane sync handler builds).

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/api/proto/controller"
	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	controllerapi "github.com/cfgis/cfgms/features/controller/api"
	"github.com/cfgis/cfgms/features/tenant"
	pkgconfig "github.com/cfgis/cfgms/pkg/config"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/testutil"
)

const (
	gitSourceRepoURL  = "https://launcher-git-source-test.cfgms.local/fleet-config"
	gitSourceSteward  = "launcher-git-steward-1"
	gitSourceLauncher = "v9.9.9" // what the repository declares; it must never reach the steward
	gitSourceNewer    = "v1.5.0"
	gitSourceOlder    = "v1.4.0"
)

// gitSourceRepoDoc is what the repository holds at the steward and tenant levels: a
// launcher declaration that must be ignored and a converge interval that must apply.
func gitSourceRepoDoc(t *testing.T) []byte {
	t.Helper()
	var c stewardtypes.StewardConfig
	c.Steward.ConvergeInterval = "7m0s"
	c.Steward.Upgrade.DesiredLauncherVersion = gitSourceLauncher
	c.Steward.Upgrade.AllowLauncherDowngrade = true
	data, err := yaml.Marshal(&c)
	require.NoError(t, err)
	return data
}

// servedConfig returns the configuration the controller serves stewardID on a config
// sync.
func (c *flowController) servedConfig(t *testing.T, stewardID string) *stewardtypes.StewardConfig {
	t.Helper()
	info, ok := c.ctrl.GetControllerService().GetStewardInfo(stewardID)
	require.True(t, ok, "the steward is registered")
	ctx := context.WithValue(ctxkeys.WithSystem(context.Background()), ctxkeys.TenantID, info.TenantID)
	resp, err := c.ctrl.GetConfigurationService().GetConfiguration(ctx, &controller.ConfigRequest{StewardId: stewardID})
	require.NoError(t, err)
	require.Equal(t, common.Status_OK, resp.GetStatus().GetCode(), resp.GetStatus().GetMessage())
	cfg, err := stewardtypes.FromProto(resp.GetConfig().GetConfig())
	require.NoError(t, err)
	return cfg
}

func assertServedLauncher(t *testing.T, cfg *stewardtypes.StewardConfig, version string, allow bool, what string) {
	t.Helper()
	assert.Equal(t, version, cfg.Steward.Upgrade.DesiredLauncherVersion, "%s: desired_launcher_version", what)
	assert.Equal(t, allow, cfg.Steward.Upgrade.AllowLauncherDowngrade, "%s: allow_launcher_downgrade", what)
	assert.Equal(t, "7m0s", cfg.Steward.ConvergeInterval, "%s: the tenant's other settings still come from git", what)
}

func TestLauncherRolloutGitSource_DeclarationReachesGitTenantSteward(t *testing.T) {
	tenantID := controllerapi.LauncherFlowTenant
	doc := gitSourceRepoDoc(t)
	tenantKey, ok := pkgconfig.TenantLevelConfigKey(pkgconfig.LevelMSP, tenantID) // a top-level tenant
	require.True(t, ok)
	repo := testutil.NewLocalGitRepo(t, map[string][]byte{
		"stewards/" + gitSourceSteward + ".yaml":             doc,
		tenantKey.Namespace + "/" + tenantKey.Name + ".yaml": doc,
	})
	controllerapi.RequireSequential(t)
	testutil.InstallLocalGitHTTPS(t, map[string]string{gitSourceRepoURL: repo})

	ctrl := startFlowController(t)
	_, err := ctrl.ctrl.GetTenantManager().CreateTenant(context.Background(), &tenant.TenantRequest{
		ID: tenantID, Name: tenantID,
		Metadata: map[string]string{
			pkgconfig.MetaKeyConfigSourceType: string(pkgconfig.ConfigSourceTypeGit),
			pkgconfig.MetaKeyConfigSourceURL:  gitSourceRepoURL,
		},
	})
	require.NoError(t, err, "create the git-sourced tenant")
	require.NoError(t, ctrl.ctrl.GetControllerService().RegisterSteward(gitSourceSteward, tenantID, "localhost:7000", "online"))
	driver := controllerapi.NewLauncherRolloutDriver(t, ctrl.ctrl.GetAPIServer())
	for _, v := range []string{gitSourceNewer, gitSourceOlder} {
		content := []byte("cfgms launcher " + v)
		rec := driver.PublishLauncher(v, "linux", "amd64", content)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		rec = driver.ApproveLauncher(v, "linux", "amd64", content)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	}

	// The repository's launcher fields reach nothing.
	assertServedLauncher(t, ctrl.servedConfig(t, gitSourceSteward), "", false, "before any rollout")

	steps := []struct {
		what    string
		do      func() *httptest.ResponseRecorder
		version string
		allow   bool
	}{
		{"tenant rollout", func() *httptest.ResponseRecorder { return driver.StartTenantLauncherRollout(tenantID, gitSourceOlder) }, gitSourceOlder, false},
		{"steward rollout", func() *httptest.ResponseRecorder {
			return driver.StartLauncherRollout(gitSourceSteward, gitSourceNewer)
		}, gitSourceNewer, false},
		{"steward rollback", func() *httptest.ResponseRecorder { return driver.RollbackLauncher(gitSourceSteward, gitSourceOlder) }, gitSourceOlder, true},
		// With the steward's declaration halted, the tenant's declaration applies again.
		{"steward halt", func() *httptest.ResponseRecorder { return driver.HaltLauncherRollout(gitSourceSteward) }, gitSourceOlder, false},
		{"tenant halt", func() *httptest.ResponseRecorder { return driver.HaltTenantLauncherRollout(tenantID) }, "", false},
	}
	for _, step := range steps {
		rec := step.do()
		require.Equal(t, http.StatusOK, rec.Code, "%s: %s", step.what, rec.Body.String())
		assertServedLauncher(t, ctrl.servedConfig(t, gitSourceSteward), step.version, step.allow, step.what)
	}
}
