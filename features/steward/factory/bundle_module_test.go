// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package factory

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	featuremodules "github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/modules/install"
	moduleruntime "github.com/cfgis/cfgms/features/steward/modules/runtime"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
	"github.com/cfgis/cfgms/pkg/testutil"
	"github.com/cfgis/cfgms/pkg/testutil/buildinputs"
)

const eventLimit = 30 * time.Second

var (
	gateBuildOnce sync.Once
	gateBinary    []byte
	gateBuildErr  error
)

// installGateBundle installs the real gate_module as bundle "widget" in an
// installation root of its own and points the factory at that root.
func installGateBundle(t *testing.T) {
	t.Helper()
	require.NoError(t, buildinputs.Track("./testdata/gate_module"))
	gateBuildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "factory-gate-*")
		if err != nil {
			gateBuildErr = err
			return
		}
		defer func() { _ = os.RemoveAll(dir) }()
		bin := filepath.Join(dir, "gate_module")
		if goruntime.GOOS == "windows" {
			bin += ".exe"
		}
		if out, err := exec.Command("go", "build", "-o", bin, "./testdata/gate_module").CombinedOutput(); err != nil {
			gateBuildErr = errors.New("build gate_module: " + string(out))
			return
		}
		gateBinary, gateBuildErr = os.ReadFile(bin)
	})
	require.NoError(t, gateBuildErr)

	root := filepath.Join(t.TempDir(), "modules")
	require.NoError(t, install.EnsureProtectedDir(root))
	sb := testutil.NewSignedBundle(t, testutil.BundleOptions{
		Name: "widget", BinaryContent: map[string][]byte{osArch(): gateBinary},
	})
	require.NoError(t, bundle.WriteInstalled(sb.Bundle, filepath.Join(root, "widget"), bundle.WriteOptions{Platform: osArch()}))
	t.Setenv(installedModulesBundleDirEnvVar, root)
}

func newGateFactory(t *testing.T) *ModuleFactory {
	t.Helper()
	f := newTestFactory()
	f.SetModuleRuntime(moduleruntime.NewModuleRuntime(shortRuntimeDir(t)), config.ModuleTrustModeController, nil)
	t.Cleanup(f.UnloadAllModules)
	return f
}

type answer struct {
	pid int
	err error
}

// callModule calls Get in the background.
func callModule(module featuremodules.Module, resourceID string) <-chan answer {
	done := make(chan answer, 1)
	go func() {
		state, err := module.Get(context.Background(), resourceID)
		if err != nil {
			done <- answer{err: err}
			return
		}
		pid, _ := state.AsMap()["pid"].(int)
		done <- answer{pid: pid}
	}()
	return done
}

func receive[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(eventLimit):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

func pidOf(t *testing.T, module featuremodules.Module) int {
	t.Helper()
	got := receive(t, callModule(module, "res"), "an answer")
	require.NoError(t, got.err)
	require.NotZero(t, got.pid)
	return got.pid
}

// heldCall is a Get that stays in flight until finish.
type heldCall struct {
	done   <-chan answer
	finish func()
}

// holdCall starts a Get and returns once the module process is serving it.
func holdCall(t *testing.T, module featuremodules.Module) heldCall {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		if conn, err := lis.Accept(); err == nil {
			accepted <- conn
		}
	}()
	done := callModule(module, lis.Addr().String())
	conn := receive(t, accepted, "the module to serve the call")
	t.Cleanup(func() { _ = conn.Close() })
	return heldCall{done: done, finish: func() {
		_, err := conn.Write([]byte{1})
		require.NoError(t, err)
	}}
}

func runningOf(t *testing.T, f *ModuleFactory) *runningBundle {
	t.Helper()
	f.mu.RLock()
	defer f.mu.RUnlock()
	running := f.bundleHandles["widget"]
	require.NotNil(t, running)
	return running
}

// awaitRefusing waits until running takes no new call. It does not take f.mu,
// which a replacement holds.
func awaitRefusing(t *testing.T, running *runningBundle) {
	t.Helper()
	require.Eventually(t, func() bool {
		running.mu.Lock()
		defer running.mu.Unlock()
		return running.refusing
	}, eventLimit, time.Millisecond)
}

func TestReplaceModule_CallsDuringAReplacement(t *testing.T) {
	installGateBundle(t)
	f := newGateFactory(t)
	held, err := f.LoadModule("widget")
	require.NoError(t, err)
	oldPID := pidOf(t, held)
	old := runningOf(t, f)
	inFlight := holdCall(t, held)
	waits := make(chan struct{}, 1)
	f.onBundleWait = func() { waits <- struct{}{} }

	swapped := make(chan struct{})
	replaced := make(chan error, 1)
	go func() {
		replaced <- f.ReplaceModule(context.Background(), "widget", func() error {
			close(swapped)
			return nil
		})
	}()
	awaitRefusing(t, old)
	during := callModule(held, "res")
	receive(t, waits, "the call to wait for the replacement")
	select {
	case <-swapped:
		t.Fatal("the swap ran while a call was in flight")
	default:
	}

	inFlight.finish()
	got := receive(t, inFlight.done, "the call in flight")
	require.NoError(t, got.err)
	assert.Equal(t, oldPID, got.pid, "the call in flight finishes with the old process")
	require.NoError(t, receive(t, replaced, "the replacement"))
	receive(t, swapped, "the swap")
	assert.Equal(t, moduleruntime.StateStopped, old.handle.GetState(), "the old process has ended")

	got = receive(t, during, "the call made during the replacement")
	require.NoError(t, got.err)
	assert.NotEqual(t, oldPID, got.pid, "a call during the replacement is answered by the new process")
	assert.Equal(t, got.pid, pidOf(t, held), "a module held from before works after the replacement")
	again, err := f.LoadModule("widget")
	require.NoError(t, err)
	assert.Same(t, held, again)
}

func TestReplaceModule_UnfinishedCallKeepsTheOldProcess(t *testing.T) {
	installGateBundle(t)
	f := newGateFactory(t)
	held, err := f.LoadModule("widget")
	require.NoError(t, err)
	oldPID := pidOf(t, held)
	old := runningOf(t, f)
	inFlight := holdCall(t, held)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	swaps := 0
	replaced := make(chan error, 1)
	go func() {
		replaced <- f.ReplaceModule(ctx, "widget", func() error { swaps++; return nil })
	}()
	awaitRefusing(t, old)
	cancel()
	err = receive(t, replaced, "the replacement")
	require.ErrorIs(t, err, ErrModuleBusy)
	require.ErrorIs(t, err, context.Canceled)
	assert.Zero(t, swaps)

	assert.Equal(t, oldPID, pidOf(t, held), "the old process takes calls again")
	inFlight.finish()
	got := receive(t, inFlight.done, "the call in flight")
	require.NoError(t, got.err)
	assert.Equal(t, oldPID, got.pid)
}

func TestReplaceModule_FailedSwapLeavesTheModuleLoadable(t *testing.T) {
	installGateBundle(t)
	f := newGateFactory(t)
	held, err := f.LoadModule("widget")
	require.NoError(t, err)
	oldPID := pidOf(t, held)

	failure := errors.New("swap failed")
	require.ErrorIs(t, f.ReplaceModule(context.Background(), "widget", func() error { return failure }), failure)
	_, err = f.LoadModule("widget")
	require.NoError(t, err)
	assert.NotEqual(t, oldPID, pidOf(t, held))
}

func TestReplaceModule_ModuleThatIsNotLoaded(t *testing.T) {
	installGateBundle(t)
	f := newGateFactory(t)
	swaps := 0
	require.NoError(t, f.ReplaceModule(context.Background(), "widget", func() error { swaps++; return nil }))
	assert.Equal(t, 1, swaps)
	assert.Empty(t, f.GetLoadedModules())
}

func TestStartUsedModule(t *testing.T) {
	installGateBundle(t)
	f := newGateFactory(t)
	require.NoError(t, f.StartUsedModule("widget"))
	assert.Empty(t, f.GetLoadedModules(), "a module nobody asked for is not started")

	held, err := f.LoadModule("widget")
	require.NoError(t, err)
	pid := pidOf(t, held)
	require.NoError(t, f.StartUsedModule("widget"))
	assert.Equal(t, pid, pidOf(t, held), "a process that runs stays")

	next := newGateFactory(t)
	next.TakeOverUse(f)
	assert.Empty(t, next.GetLoadedModules())
	require.NoError(t, next.StartUsedModule("widget"))
	assert.Equal(t, []string{"widget"}, next.GetLoadedModules())

	f.UnloadModule("widget")
	require.NoError(t, f.StartUsedModule("widget"))
	assert.Empty(t, f.GetLoadedModules(), "an unloaded module is not in use")

	next.Close(context.Background())
	assert.ErrorIs(t, next.StartUsedModule("widget"), ErrFactoryClosed)
}

// A module that has not started yet is in use from the first request on.
func TestStartUsedModule_ModuleThatNeverStarted(t *testing.T) {
	installGateBundle(t)
	f := newGateFactory(t)
	// The mode "strict" refuses the test publisher, so the process does not start.
	f.moduleTrustMode = config.ModuleTrustModeStrict
	_, err := f.LoadModule("widget")
	require.Error(t, err)
	assert.Error(t, f.StartUsedModule("widget"))
}

func TestReplaceModule_TwoFactories(t *testing.T) {
	installGateBundle(t)
	first, second := newGateFactory(t), newGateFactory(t)
	a, err := first.LoadModule("widget")
	require.NoError(t, err)
	b, err := second.LoadModule("widget")
	require.NoError(t, err)
	oldA, oldB := pidOf(t, a), pidOf(t, b)
	runningA, runningB := runningOf(t, first), runningOf(t, second)

	require.NoError(t, first.ReplaceModule(context.Background(), "widget", func() error {
		return second.ReplaceModule(context.Background(), "widget", func() error {
			assert.Equal(t, moduleruntime.StateStopped, runningA.handle.GetState())
			assert.Equal(t, moduleruntime.StateStopped, runningB.handle.GetState())
			return nil
		})
	}))
	assert.NotEqual(t, oldA, pidOf(t, a))
	assert.NotEqual(t, oldB, pidOf(t, b))
}

// Calls and replacements at the same time: every call is answered.
func TestReplaceModule_ConcurrentCalls(t *testing.T) {
	installGateBundle(t)
	f := newGateFactory(t)
	held, err := f.LoadModule("widget")
	require.NoError(t, err)

	stop := make(chan struct{})
	var answered atomic.Int64
	awaitAnswers := func() {
		from := answered.Load()
		require.Eventually(t, func() bool { return answered.Load() > from }, eventLimit, time.Millisecond)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if _, err := held.Get(context.Background(), "res"); err != nil {
					t.Errorf("Get: %v", err)
					return
				}
				answered.Add(1)
			}
		}()
	}
	awaitAnswers()
	for range 3 {
		assert.NoError(t, f.ReplaceModule(context.Background(), "widget", func() error { return nil }))
		awaitAnswers()
	}
	close(stop)
	wg.Wait()
}

func TestLoadModule_StartsAProcessThatEndedAgain(t *testing.T) {
	installGateBundle(t)
	f := newGateFactory(t)
	held, err := f.LoadModule("widget")
	require.NoError(t, err)
	pid := pidOf(t, held)
	process, err := os.FindProcess(pid)
	require.NoError(t, err)
	require.NoError(t, process.Kill())
	require.Eventually(t, runningOf(t, f).handle.Exited, eventLimit, time.Millisecond)

	_, err = f.LoadModule("widget")
	require.NoError(t, err)
	assert.NotEqual(t, pid, pidOf(t, held))
}

// The files of a module can change without ReplaceModule of this factory.
func TestLoadModule_EndsTheProcessOfAnotherBundleThanTheInstalledOne(t *testing.T) {
	installGateBundle(t)
	f := newGateFactory(t)
	held, err := f.LoadModule("widget")
	require.NoError(t, err)
	old := runningOf(t, f)
	manifest := filepath.Join(defaultInstalledModulesRoot(), "widget", bundle.ManifestFileName)
	content, err := os.ReadFile(manifest)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(manifest, append(content, "# another version\n"...), 0o600))

	// The changed bundle does not pass its check, so nothing is left to answer.
	_, err = f.LoadModule("widget")
	require.Error(t, err)
	assert.True(t, old.handle.Exited())
	_, err = held.Get(context.Background(), "res")
	require.Error(t, err)
}

func TestClose_KillsAProcessThatServesACallWhenTheContextEnds(t *testing.T) {
	installGateBundle(t)
	f := newGateFactory(t)
	held, err := f.LoadModule("widget")
	require.NoError(t, err)
	old := runningOf(t, f)
	inFlight := holdCall(t, held)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f.Close(ctx)

	assert.True(t, old.handle.Exited())
	require.Error(t, receive(t, inFlight.done, "the call in flight").err)
}

func TestClose_WaitsForTheCallAndStartsNoProcess(t *testing.T) {
	installGateBundle(t)
	f := newGateFactory(t)
	held, err := f.LoadModule("widget")
	require.NoError(t, err)
	old := runningOf(t, f)
	inFlight := holdCall(t, held)

	closed := make(chan struct{})
	go func() {
		f.Close(context.Background())
		close(closed)
	}()
	awaitRefusing(t, old)
	inFlight.finish()
	require.NoError(t, receive(t, inFlight.done, "the call in flight").err)
	receive(t, closed, "Close")

	assert.Equal(t, moduleruntime.StateStopped, old.handle.GetState())
	_, err = held.Get(context.Background(), "res")
	require.ErrorIs(t, err, ErrFactoryClosed)
	_, err = f.LoadModule("widget")
	require.ErrorIs(t, err, ErrFactoryClosed)
	_, err = f.LoadModule("file")
	require.NoError(t, err, "built-in modules stay usable")
}

func TestClose_EndsTheWaitOfAReplacement(t *testing.T) {
	installGateBundle(t)
	f := newGateFactory(t)
	held, err := f.LoadModule("widget")
	require.NoError(t, err)
	old := runningOf(t, f)
	inFlight := holdCall(t, held)

	replaced := make(chan error, 1)
	go func() {
		replaced <- f.ReplaceModule(context.Background(), "widget", func() error { return nil })
	}()
	awaitRefusing(t, old)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	closed := make(chan struct{})
	go func() {
		f.Close(ctx)
		close(closed)
	}()
	require.ErrorIs(t, receive(t, replaced, "the replacement"), ErrModuleBusy)
	receive(t, closed, "Close")
	assert.Equal(t, moduleruntime.StateStopped, old.handle.GetState(), "a busy process is stopped all the same")
	receive(t, inFlight.done, "the call in flight")
}
