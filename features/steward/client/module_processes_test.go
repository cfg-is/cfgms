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
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/discovery"
	"github.com/cfgis/cfgms/features/steward/factory"
	"github.com/cfgis/cfgms/features/steward/modules/install"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
	"github.com/cfgis/cfgms/pkg/testutil"
	"github.com/cfgis/cfgms/pkg/testutil/buildinputs"
)

// installWidget installs the real yaml_module, built with ldflags, as version of
// the bundle "widget" in the folder root.
func installWidget(t *testing.T, root, version, ldflags string) {
	t.Helper()
	own := goruntime.GOOS + "-" + goruntime.GOARCH
	const source = "../execution/testdata/yaml_module"
	require.NoError(t, buildinputs.Track(source))
	bin := filepath.Join(t.TempDir(), "yaml_module")
	if goruntime.GOOS == "windows" {
		bin += ".exe"
	}
	// #nosec G204 -- fixed package path; ldflags come from the tests.
	out, err := exec.Command("go", "build", "-ldflags", ldflags, "-o", bin, source).CombinedOutput()
	require.NoError(t, err, "build yaml_module: %s", out)
	binary, err := os.ReadFile(bin)
	require.NoError(t, err)
	sb := testutil.NewSignedBundle(t, testutil.BundleOptions{
		Publisher: "acme-corp", Name: "widget", Version: version, BinaryContent: map[string][]byte{own: binary},
	})
	require.NoError(t, bundle.WriteInstalled(sb.Bundle, filepath.Join(root, "widget"), bundle.WriteOptions{Platform: own}))
}

// newModuleProcessClient installs the real yaml_module as bundle "widget" and
// returns a client with a real observe loader. The module answers with a
// loopback address that accepts connections as long as its process runs.
func newModuleProcessClient(t *testing.T) (*TransportClient, *factory.ModuleFactory) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "modules")
	require.NoError(t, install.EnsureProtectedDir(root))
	installWidget(t, root, "1.0.0", "")
	t.Setenv(install.BundleDirEnvVar, root)

	runtimeDir := t.TempDir()
	if goruntime.GOOS != "windows" {
		// Unix socket paths have a short length limit.
		var err error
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

// initializeDuringReplacement starts a new config executor while a module
// replacement of the client's executor runs, and returns when it waits for that
// one. finish ends the replacement and returns the result of the initialization.
func initializeDuringReplacement(t *testing.T, c *TransportClient) (finish func() error) {
	t.Helper()
	replaced := c.GetConfigExecutor()
	inSwap, endSwap := make(chan struct{}), make(chan struct{})
	replacement, initialized := make(chan error, 1), make(chan error, 1)
	release := sync.OnceFunc(func() { close(endSwap) })
	t.Cleanup(release)
	go func() {
		replacement <- replaced.ReplaceModule(context.Background(), "widget", func() error {
			close(inSwap)
			<-endSwap
			return nil
		})
	}()
	<-inSwap
	go func() { initialized <- c.InitializeConfigExecutor("tenant") }()
	require.Eventually(t, func() bool { return goroutineIn("(*ModuleFactory).TakeOverUse") }, 30*time.Second, 10*time.Millisecond)
	return func() error {
		release()
		require.NoError(t, <-replacement)
		return <-initialized
	}
}

// A module replacement can last as long as the calls it waits for. A new executor
// waits for it; everything else of the client does not.
func TestInitializeConfigExecutor_LeavesTheClientUsableWhileItWaits(t *testing.T) {
	c, _ := newModuleProcessClient(t)
	replaced := c.GetConfigExecutor()
	finish := initializeDuringReplacement(t, c)

	require.Eventually(t, func() bool {
		if !c.mu.TryLock() {
			return false
		}
		c.mu.Unlock()
		return true
	}, 30*time.Second, 10*time.Millisecond, "the client lock is free")
	assert.Same(t, replaced, c.GetConfigExecutor(), "the replaced executor serves until the new one is complete")

	require.NoError(t, finish())
	assert.NotSame(t, replaced, c.GetConfigExecutor())
}

func TestInitializeConfigExecutor_DisconnectedWhileItWaits(t *testing.T) {
	c, _ := newModuleProcessClient(t)
	replaced := c.GetConfigExecutor()
	finish := initializeDuringReplacement(t, c)

	disconnected := make(chan error, 1)
	go func() { disconnected <- c.Disconnect(context.Background()) }()
	require.Eventually(t, func() bool {
		c.mu.RLock()
		defer c.mu.RUnlock()
		return c.disconnected
	}, 30*time.Second, 10*time.Millisecond)

	require.ErrorIs(t, finish(), errClientDisconnected)
	require.NoError(t, <-disconnected)
	assert.Same(t, replaced, c.GetConfigExecutor(), "a disconnected client takes no new executor")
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

// requireBrokenWidget installs a version of widget that does not start and
// returns the status of an apply that requires it and has no resource.
func requireBrokenWidget(t *testing.T, c *TransportClient, loader *factory.ModuleFactory) *cpTypes.ConfigStatusReport {
	t.Helper()
	root := os.Getenv(install.BundleDirEnvVar)
	executor := c.GetConfigExecutor()
	require.NoError(t, executor.ReplaceModule(context.Background(), "widget", func() error {
		return loader.ReplaceModule(context.Background(), "widget", func() error {
			if err := os.RemoveAll(filepath.Join(root, "widget")); err != nil {
				return err
			}
			installWidget(t, root, "1.1.0", "-X main.failStart=yes")
			return nil
		})
	}))
	executor.SetModuleInstaller(&install.Installer{Root: root, Mode: stewardconfig.ModuleTrustModeController})
	report, err := executor.ApplyConfiguration(context.Background(),
		[]byte(`{"steward":{"id":"s"},"required_modules":[{"name":"acme-corp/widget","version":"1.1.0"}]}`), "v")
	require.NoError(t, err)
	return report
}

func TestInitializeConfigExecutor_ReportsAModuleOnlyTheObserveLoaderUses(t *testing.T) {
	c, loader := newModuleProcessClient(t)
	loaderModuleAddr(t, loader)

	report := requireBrokenWidget(t, c, loader)
	assert.Equal(t, "ERROR", report.Status)
	assert.Contains(t, report.Modules["widget"].Message, "does not start")
}

func TestInitializeConfigExecutor_ReportsAModuleTheReplacedExecutorUsed(t *testing.T) {
	c, loader := newModuleProcessClient(t)
	replaced := executorModuleAddr(t, c)
	require.NoError(t, c.InitializeConfigExecutor("tenant"))
	require.Eventually(t, func() bool { return !moduleProcessRuns(replaced) }, 30*time.Second, 10*time.Millisecond)

	report := requireBrokenWidget(t, c, loader)
	assert.Equal(t, "ERROR", report.Status)
	assert.Contains(t, report.Modules["widget"].Message, "does not start")
}

func TestInitializeConfigExecutor_DoesNotStartAModuleNothingUses(t *testing.T) {
	c, loader := newModuleProcessClient(t)

	assert.Equal(t, "OK", requireBrokenWidget(t, c, loader).Status)
}
