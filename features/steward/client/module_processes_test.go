// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package client

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/discovery"
	"github.com/cfgis/cfgms/features/steward/factory"
	"github.com/cfgis/cfgms/features/steward/modules/install"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
	"github.com/cfgis/cfgms/pkg/testutil"
	"github.com/cfgis/cfgms/pkg/testutil/buildinputs"
)

// newModuleProcessClient installs the real yaml_module as bundle "widget" and
// returns a client with a real observe loader. The module answers with a
// loopback address that accepts connections as long as its process runs.
func newModuleProcessClient(t *testing.T) (*TransportClient, *factory.ModuleFactory) {
	t.Helper()
	own := goruntime.GOOS + "-" + goruntime.GOARCH
	const source = "../execution/testdata/yaml_module"
	require.NoError(t, buildinputs.Track(source))
	bin := filepath.Join(t.TempDir(), "yaml_module")
	if goruntime.GOOS == "windows" {
		bin += ".exe"
	}
	// #nosec G204 -- fixed package path.
	out, err := exec.Command("go", "build", "-o", bin, source).CombinedOutput()
	require.NoError(t, err, "build yaml_module: %s", out)
	binary, err := os.ReadFile(bin)
	require.NoError(t, err)

	root := filepath.Join(t.TempDir(), "modules")
	require.NoError(t, install.EnsureProtectedDir(root))
	sb := testutil.NewSignedBundle(t, testutil.BundleOptions{Name: "widget", BinaryContent: map[string][]byte{own: binary}})
	require.NoError(t, bundle.WriteInstalled(sb.Bundle, filepath.Join(root, "widget"), bundle.WriteOptions{Platform: own}))
	t.Setenv(install.BundleDirEnvVar, root)

	runtimeDir := t.TempDir()
	if goruntime.GOOS != "windows" {
		// Unix socket paths have a short length limit.
		runtimeDir, err = os.MkdirTemp("/tmp", "cfgms-client-rt-")
		require.NoError(t, err)
		t.Cleanup(func() { _ = os.RemoveAll(runtimeDir) })
	}
	t.Setenv("CFGMS_MODULE_RUNTIME_DIR", runtimeDir)

	loader := factory.New(discovery.ModuleRegistry{}, stewardconfig.ErrorHandlingConfig{}, logging.NewNoopLogger())
	loader.SetModuleRuntime(factory.NewDefaultModuleRuntime(), stewardconfig.ModuleTrustModeController, nil)
	t.Cleanup(loader.UnloadAllModules)

	c, err := NewTransportClient(&TransportConfig{
		ControllerURL: "127.0.0.1:1", Logger: newTestLogger(t), ObserveModuleLoader: loader,
		ModuleTrustMode: stewardconfig.ModuleTrustModeController,
	})
	require.NoError(t, err)
	c.SetStewardID("steward-module-processes")
	t.Cleanup(func() { assert.NoError(t, c.Disconnect(context.Background())) })
	require.NoError(t, c.InitializeConfigExecutor("tenant"))
	return c, loader
}

// executorModuleAddr runs widget through the client's current executor and
// returns the address of the process that answered.
func executorModuleAddr(t *testing.T, c *TransportClient) string {
	t.Helper()
	executor := c.GetConfigExecutor()
	executor.SetDriftMode(stewardconfig.DriftModeMonitor)
	result := executor.ExecuteResource(context.Background(), stewardconfig.ResourceConfig{
		Name: "r", Module: "widget", Config: map[string]interface{}{"key": "value", "alive_addr": "none"},
	})
	require.NotNil(t, result.StateDiff, "%+v", result)
	addr, _ := result.StateDiff.ChangedFields["alive_addr"].Current.(string)
	require.NotEmpty(t, addr, "%s", result.Error)
	return addr
}

func loaderModuleAddr(t *testing.T, loader *factory.ModuleFactory) string {
	t.Helper()
	module, err := loader.LoadModule("widget")
	require.NoError(t, err)
	state, err := module.Get(context.Background(), "res")
	require.NoError(t, err)
	addr, _ := state.AsMap()["alive_addr"].(string)
	require.NotEmpty(t, addr)
	return addr
}

func moduleProcessRuns(addr string) bool {
	conn, err := net.DialTimeout("tcp", addr, 30*time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func TestInitializeConfigExecutor_StopsModuleProcessesOfTheReplacedExecutor(t *testing.T) {
	c, loader := newModuleProcessClient(t)
	observed := loaderModuleAddr(t, loader)
	replaced := executorModuleAddr(t, c)
	require.True(t, moduleProcessRuns(replaced))

	require.NoError(t, c.InitializeConfigExecutor("tenant"))

	require.Eventually(t, func() bool { return !moduleProcessRuns(replaced) }, 30*time.Second, 10*time.Millisecond)
	assert.True(t, moduleProcessRuns(executorModuleAddr(t, c)), "the new executor starts its own")
	assert.True(t, moduleProcessRuns(observed), "the observe loader is not replaced")
}

func TestDisconnect_StopsModuleProcesses(t *testing.T) {
	c, loader := newModuleProcessClient(t)
	observed := loaderModuleAddr(t, loader)
	replaced := executorModuleAddr(t, c)
	// An apply that still runs keeps the replaced executor's processes alive.
	c.configApplyMu.Lock()
	defer c.configApplyMu.Unlock()
	require.NoError(t, c.InitializeConfigExecutor("tenant"))
	current := executorModuleAddr(t, c)
	require.True(t, moduleProcessRuns(replaced))

	// The time for the apply is over.
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	require.NoError(t, c.Disconnect(ended))

	assert.False(t, moduleProcessRuns(replaced), "replaced executor")
	assert.False(t, moduleProcessRuns(current), "current executor")
	assert.False(t, moduleProcessRuns(observed), "observe loader")
	_, err := loader.LoadModule("widget")
	assert.ErrorIs(t, err, factory.ErrFactoryClosed)
}

func TestAwaitApplyEnd(t *testing.T) {
	c, _ := newModuleProcessClient(t)
	c.configApplyMu.Lock()
	ended := make(chan struct{})
	go func() {
		c.awaitApplyEnd(context.Background())
		close(ended)
	}()
	for range 3 {
		select {
		case <-ended:
			t.Fatal("the wait ended while the apply ran")
		case <-time.After(50 * time.Millisecond):
		}
	}
	c.configApplyMu.Unlock()
	select {
	case <-ended:
	case <-time.After(30 * time.Second):
		t.Fatal("the wait did not end with the apply")
	}
	require.True(t, c.configApplyMu.TryLock(), "the wait does not keep the lock")
	c.configApplyMu.Unlock()
}

func TestModuleInstaller_ReplaceHoldsEveryOwner(t *testing.T) {
	c, loader := newModuleProcessClient(t)
	ctl := newReportOnlyController(t)
	prov := grpcCP.New(grpcCP.ModeClient)
	require.NoError(t, prov.Initialize(context.Background(), map[string]interface{}{
		"mode": "client", "addr": ctl.addr, "tls_config": ctl.clientTLS(t), "steward_id": reportOnlyStewardID,
	}))
	require.NoError(t, prov.Start(context.Background()))
	t.Cleanup(func() { _ = prov.Stop(context.Background()) })
	c.mu.Lock()
	c.controlPlane = prov
	c.mu.Unlock()

	observed := loaderModuleAddr(t, loader)
	replaced := executorModuleAddr(t, c)
	// The replaced executor keeps its processes while an apply runs.
	c.configApplyMu.Lock()
	defer c.configApplyMu.Unlock()
	require.NoError(t, c.InitializeConfigExecutor("tenant"))
	executed := executorModuleAddr(t, c)
	require.True(t, moduleProcessRuns(replaced))
	installer, ok := c.newModuleInstaller(c.GetConfigExecutor()).(*install.Installer)
	require.True(t, ok)
	require.NotNil(t, installer.Replace)

	swaps := 0
	require.NoError(t, installer.Replace(context.Background(), "widget", func() error {
		swaps++
		assert.False(t, moduleProcessRuns(executed), "executor")
		assert.False(t, moduleProcessRuns(replaced), "replaced executor")
		assert.False(t, moduleProcessRuns(observed), "observe loader")
		return nil
	}))
	assert.Equal(t, 1, swaps)
	assert.True(t, moduleProcessRuns(executorModuleAddr(t, c)))
	assert.True(t, moduleProcessRuns(loaderModuleAddr(t, loader)))
}
