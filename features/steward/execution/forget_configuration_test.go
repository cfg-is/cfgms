// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package execution_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/execution"
	"github.com/cfgis/cfgms/features/steward/modules/install"
)

// TestExecutor_ForgetConfiguration: after a config was applied and its monitors,
// drift modes and module installer set, ForgetConfiguration leaves the executor
// as one that never applied a controller config.
func TestExecutor_ForgetConfiguration(t *testing.T) {
	e := newMonitorExecutor(t)
	execution.ExecutorFactory(e).RegisterModule("obs", &observableModule{
		state: map[string]interface{}{"state": "present", "owner": "n1"},
	})
	mon := newMonitorTestModule()
	execution.ExecutorFactory(e).RegisterModule("testmon", mon)

	report := e.ExecuteConfiguration(context.Background(),
		stewardconfig.StewardConfig{Resources: singleResourceCfg("res1", "obs")})
	require.Equal(t, 1, report.SuccessfulCount)
	require.Equal(t, "n1", e.CollectModuleDNAAttributes(context.Background())["res1.owner"])
	require.NoError(t, e.StartMonitors(context.Background(), singleResourceCfg("res2", "testmon")))
	require.Equal(t, 1, mon.MonitorCallCount())
	e.SetDriftMode(stewardconfig.DriftModeMonitor)
	e.SetModuleDriftModes(map[string]stewardconfig.DriftMode{"obs": stewardconfig.DriftModeApply})
	e.SetModuleInstaller(&install.Installer{Root: t.TempDir(), Mode: stewardconfig.ModuleTrustModeStrict})

	e.ForgetConfiguration()

	assert.Equal(t, 1, mon.CloseCallCount(), "the monitors the config started are stopped")
	assert.Empty(t, e.CollectModuleDNAAttributes(context.Background()), "no module DNA of the resources it managed is kept")
	assert.Equal(t, stewardconfig.DriftMode(""), execution.ExecutorDriftMode(e))
	assert.Nil(t, execution.ExecutorModuleDriftModes(e))
	assert.Nil(t, execution.ExecutorModuleInstaller(e))

	// Forgetting twice, or with nothing applied, is safe.
	e.ForgetConfiguration()
	assert.Equal(t, 1, mon.CloseCallCount())
}
