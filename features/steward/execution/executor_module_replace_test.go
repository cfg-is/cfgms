// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package execution_test

import (
	"context"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/features/steward/discovery"
	"github.com/cfgis/cfgms/features/steward/execution"
	"github.com/cfgis/cfgms/features/steward/factory"
	moduleruntime "github.com/cfgis/cfgms/features/steward/modules/runtime"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
)

// versionConfig requires widget at version and has one resource whose desired
// value is that version, so it is compliant only when that version answers.
func versionConfig(t *testing.T, version string) []byte {
	t.Helper()
	return requiringConfig(t, version, map[string]interface{}{
		"name": "uses-module", "module": "widget", "config": map[string]interface{}{"key": version},
	})
}

// requiringConfig requires widget at version and has the given resources.
func requiringConfig(t *testing.T, version string, resources ...map[string]interface{}) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]interface{}{
		"steward":          map[string]interface{}{"id": "s"},
		"resources":        resources,
		"required_modules": []stewardtypes.RequiredModule{{Name: "acme-corp/widget", Version: version}},
	})
	require.NoError(t, err)
	return data
}

// runningAnswer asks the running process of module for its version and the
// address that accepts connections while it runs.
func runningAnswer(t *testing.T, module modules.Module) (version, aliveAddr string) {
	t.Helper()
	state, err := module.Get(context.Background(), "res")
	require.NoError(t, err)
	version, _ = state.AsMap()["key"].(string)
	aliveAddr, _ = state.AsMap()["alive_addr"].(string)
	require.NotEmpty(t, aliveAddr)
	return version, aliveAddr
}

func processRuns(aliveAddr string) bool {
	conn, err := net.DialTimeout("tcp", aliveAddr, 30*time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// newReplacingExecutor is an executor whose installer replaces modules through
// it, as the controller-connected steward's does.
func newReplacingExecutor(t *testing.T, f *rmFixture) (*execution.Executor, func()) {
	t.Helper()
	installer := f.installer(stewardtypes.ModuleTrustModeController)
	ex := newRMExecutor(t, stewardtypes.ModuleTrustModeController, installer)
	installer.Replace = ex.ReplaceModule
	// A config sync sets the installer again.
	return ex, func() { ex.SetModuleInstaller(installer) }
}

func applyVersion(t *testing.T, ex *execution.Executor, version string) *cpTypes.ConfigStatusReport {
	t.Helper()
	report, err := ex.ApplyConfiguration(context.Background(), versionConfig(t, version), version)
	require.NoError(t, err)
	return report
}

func TestApplyConfiguration_NewModuleVersionReplacesTheRunningProcess(t *testing.T) {
	f := newRMFixture(t)
	ex, sync := newReplacingExecutor(t, f)

	f.publishBinary("acme-corp", "widget", "1.0.0", moduleBytes(t, "-X main.version=1.0.0"))
	require.Equal(t, "OK", applyVersion(t, ex, "1.0.0").Status)
	held, err := execution.ExecutorFactory(ex).LoadModule("widget")
	require.NoError(t, err)
	version, first := runningAnswer(t, held)
	require.Equal(t, "1.0.0", version)
	require.True(t, processRuns(first))

	f.publishBinary("acme-corp", "widget", "1.1.0", moduleBytes(t, "-X main.version=1.1.0"))
	sync()
	report := applyVersion(t, ex, "1.1.0")
	assert.Equal(t, "OK", report.Status, "%v", report.Modules["widget"].Details)
	version, second := runningAnswer(t, held)
	assert.Equal(t, "1.1.0", version, "the process that answers is the new version")
	assert.NotEqual(t, first, second)
	assert.False(t, processRuns(first), "the old process has ended")

	f.publishBinary("acme-corp", "widget", "1.2.0", moduleBytes(t, "-X main.version=1.2.0 -X main.failStart=yes"))
	sync()
	report = applyVersion(t, ex, "1.2.0")
	assert.Equal(t, "ERROR", report.Status)
	assert.Equal(t, "ERROR", report.Modules["widget"].Status)
	installed, err := bundle.DiscoverInstalled(f.root)
	require.NoError(t, err)
	assert.Equal(t, "1.2.0", installed["widget"].Bundle.Manifest.Version)
	assert.False(t, processRuns(second), "no process of an older version is left")
	_, err = held.Get(context.Background(), "res")
	assert.Error(t, err)

	// The report stays ERROR while the installed version does not start.
	assert.Equal(t, "ERROR", applyVersion(t, ex, "1.2.0").Status)
}

// A module can be in use without a resource of the configuration.
func TestApplyConfiguration_NewVersionThatDoesNotStartIsReportedWithoutAResource(t *testing.T) {
	f := newRMFixture(t)
	ex, sync := newReplacingExecutor(t, f)
	f.publishBinary("acme-corp", "widget", "1.0.0", moduleBytes(t, "-X main.version=1.0.0"))
	require.Equal(t, "OK", applyVersion(t, ex, "1.0.0").Status)

	f.publishBinary("acme-corp", "widget", "1.1.0", moduleBytes(t, "-X main.version=1.1.0 -X main.failStart=yes"))
	sync()
	for range 2 {
		report, err := ex.ApplyConfiguration(context.Background(), requiringConfig(t, "1.1.0"), "v")
		require.NoError(t, err)
		assert.Equal(t, "ERROR", report.Status)
		require.Contains(t, report.Modules, "widget")
		assert.Equal(t, "ERROR", report.Modules["widget"].Status)
		assert.Contains(t, report.Modules["widget"].Message, "does not start")
	}
}

// The observe sweep loads modules with a loader of its own.
func TestApplyConfiguration_ModuleOfTheObserveLoaderThatDoesNotStartIsReported(t *testing.T) {
	f := newRMFixture(t)
	loader := factory.New(discovery.ModuleRegistry{}, stewardtypes.ErrorHandlingConfig{}, logging.NewNoopLogger())
	loader.SetModuleRuntime(moduleruntime.NewModuleRuntime(shortRuntimeDir(t)), stewardtypes.ModuleTrustModeController, nil)
	t.Cleanup(loader.UnloadAllModules)
	installer := f.installer(stewardtypes.ModuleTrustModeController)
	ex := newRMExecutorWithConfig(t, &execution.ExecutorConfig{
		Logger: logging.NewNoopLogger(), ModuleTrustMode: stewardtypes.ModuleTrustModeController, ObserveLoader: loader,
	}, installer)
	installer.Replace = func(ctx context.Context, name string, swap func() error) error {
		return ex.ReplaceModule(ctx, name, func() error { return loader.ReplaceModule(ctx, name, swap) })
	}
	apply := func(version string) *cpTypes.ConfigStatusReport {
		t.Helper()
		report, err := ex.ApplyConfiguration(context.Background(), requiringConfig(t, version), version)
		require.NoError(t, err)
		return report
	}

	f.publishBinary("acme-corp", "widget", "1.0.0", moduleBytes(t, "-X main.version=1.0.0"))
	require.Equal(t, "OK", apply("1.0.0").Status)
	observed, err := loader.LoadModule("widget")
	require.NoError(t, err)
	version, first := runningAnswer(t, observed)
	require.Equal(t, "1.0.0", version)

	f.publishBinary("acme-corp", "widget", "1.1.0", moduleBytes(t, "-X main.version=1.1.0 -X main.failStart=yes"))
	for range 2 {
		report := apply("1.1.0")
		assert.Equal(t, "ERROR", report.Status)
		require.Contains(t, report.Modules, "widget")
		assert.Equal(t, "ERROR", report.Modules["widget"].Status)
		assert.Contains(t, report.Modules["widget"].Message, "does not start")
	}
	assert.False(t, processRuns(first))

	f.publishBinary("acme-corp", "widget", "1.2.0", moduleBytes(t, "-X main.version=1.2.0"))
	assert.Equal(t, "OK", apply("1.2.0").Status)
	version, _ = runningAnswer(t, observed)
	assert.Equal(t, "1.2.0", version)
	assert.Empty(t, execution.ExecutorFactory(ex).GetLoadedModules(), "the executor starts no process of a module it does not use")
}

func TestExecutorClose_StopsModuleProcessesAndStartsNone(t *testing.T) {
	f := newRMFixture(t)
	ex, _ := newReplacingExecutor(t, f)
	f.publishBinary("acme-corp", "widget", "1.0.0", moduleBytes(t, "-X main.version=1.0.0"))
	require.Equal(t, "OK", applyVersion(t, ex, "1.0.0").Status)
	held, err := execution.ExecutorFactory(ex).LoadModule("widget")
	require.NoError(t, err)
	_, addr := runningAnswer(t, held)

	ex.Close(context.Background())
	ex.Close(context.Background())

	assert.False(t, processRuns(addr))
	_, err = held.Get(context.Background(), "res")
	require.ErrorIs(t, err, factory.ErrFactoryClosed)
	_, err = execution.ExecutorFactory(ex).LoadModule("widget")
	require.ErrorIs(t, err, factory.ErrFactoryClosed)
	assert.Equal(t, "ERROR", applyVersion(t, ex, "1.0.0").Status, "an apply after Close starts no process")
}
