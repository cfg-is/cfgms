// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package factory

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/features/modules/adapter"
	moduleruntime "github.com/cfgis/cfgms/features/steward/modules/runtime"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
)

// replaceDrainTimeout is the longest ReplaceModule and Close wait for the
// running calls of a module process before they give up the wait.
const replaceDrainTimeout = 2 * time.Minute

var (
	// ErrModuleBusy is returned by ReplaceModule when the running calls of the
	// module did not finish in time. The module process keeps running and the
	// swap has not run.
	ErrModuleBusy = errors.New("module did not finish its current call; it keeps running")
	// ErrFactoryClosed is returned when a module process would have to start
	// after Close.
	ErrFactoryClosed = errors.New("module factory is closed: no module process is started")
	// errModuleUnloaded is returned by a call on a bundle module that the
	// factory no longer holds.
	errModuleUnloaded = errors.New("module is unloaded")
)

// runningBundle is one module process and the count of the calls it is serving.
type runningBundle struct {
	handle *moduleruntime.ModuleHandle
	client *adapter.Client
	// installRoot is the folder the process was started from, and manifest the
	// content of its module.yaml at that time.
	installRoot string
	manifest    []byte

	mu       sync.Mutex
	calls    int
	refusing bool
	// idle, when not nil, is closed when the last call ends.
	idle chan struct{}
}

// begin takes a call slot. It returns false when the process takes no new call.
func (r *runningBundle) begin() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.refusing {
		return false
	}
	r.calls++
	return true
}

// end gives back the slot begin took.
func (r *runningBundle) end() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls--
	if r.calls == 0 && r.idle != nil {
		close(r.idle)
		r.idle = nil
	}
}

// refuse makes begin return false from now on.
func (r *runningBundle) refuse() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.refusing = true
}

// drain refuses new calls and waits until the running ones are done. When ctx
// ends first, new calls are taken again and the error of ctx is returned. It is
// called under the factory lock only, so a process has one drain at a time.
func (r *runningBundle) drain(ctx context.Context) error {
	r.mu.Lock()
	r.refusing = true
	if r.calls == 0 {
		r.mu.Unlock()
		return nil
	}
	idle := make(chan struct{})
	r.idle = idle
	r.mu.Unlock()

	select {
	case <-idle:
		return nil
	case <-ctx.Done():
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.calls == 0 {
		return nil
	}
	r.refusing, r.idle = false, nil
	return ctx.Err()
}

// outdated reports whether another bundle is installed now than the one the
// process was started from: each version has a manifest of its own. A manifest
// that cannot be read says nothing.
func (r *runningBundle) outdated() bool {
	installed := readManifest(r.installRoot)
	return installed != nil && !bytes.Equal(installed, r.manifest)
}

// maxManifestBytes bounds what readManifest reads.
const maxManifestBytes = 1 << 20

// readManifest returns the module.yaml of an installed bundle, or nil.
func readManifest(installRoot string) []byte {
	file, err := os.Open(filepath.Join(installRoot, bundle.ManifestFileName)) // #nosec G304 -- fixed name in the installation folder
	if err != nil {
		return nil
	}
	defer func() { _ = file.Close() }()
	content, err := io.ReadAll(io.LimitReader(file, maxManifestBytes))
	if err != nil {
		return nil
	}
	return content
}

// bundleModule is the cached instance of an installed bundle module. It stays
// valid when the module process is replaced: a call goes to the process that
// runs at that time, and starts it when none does.
type bundleModule struct {
	factory *ModuleFactory
	name    string
	// current is the process this module last used; it refuses calls once it
	// is stopped or being replaced.
	current atomic.Pointer[runningBundle]
}

var _ modules.Module = (*bundleModule)(nil)

// Get retrieves the current resource state from the module process.
func (m *bundleModule) Get(ctx context.Context, resourceID string) (modules.ConfigState, error) {
	running, err := m.beginCall()
	if err != nil {
		return nil, err
	}
	defer running.end()
	return running.client.Get(ctx, resourceID)
}

// Set applies the desired state through the module process.
func (m *bundleModule) Set(ctx context.Context, resourceID string, config modules.ConfigState) error {
	running, err := m.beginCall()
	if err != nil {
		return err
	}
	defer running.end()
	return running.client.Set(ctx, resourceID, config)
}

// beginCall returns the process to call, with a call slot taken. The caller
// gives the slot back with end.
func (m *bundleModule) beginCall() (*runningBundle, error) {
	if running := m.current.Load(); running != nil && running.begin() {
		return running, nil
	}
	return m.factory.beginBundleCall(m)
}

// beginBundleCall is the path of a call that the last used process did not
// take. Taking f.mu waits for a replacement to finish. The caller holds no call
// slot here, so a replacement never waits for it.
func (f *ModuleFactory) beginBundleCall(m *bundleModule) (*runningBundle, error) {
	if f.onBundleWait != nil {
		f.onBundleWait()
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.instances[m.name] != modules.Module(m) {
		return nil, fmt.Errorf("module %s: %w", m.name, errModuleUnloaded)
	}
	running, err := f.runningBundleLocked(m)
	if err != nil {
		return nil, err
	}
	if !running.begin() {
		return nil, fmt.Errorf("module %s: %w", m.name, errModuleUnloaded)
	}
	return running, nil
}

// runningBundleLocked returns the process of m's module. It starts one from the
// installed bundle when none runs, when the last one has ended, or when it was
// started from another bundle than the installed one.
//
// Callers must hold f.mu.
func (f *ModuleFactory) runningBundleLocked(m *bundleModule) (*runningBundle, error) {
	running, ok := f.bundleHandles[m.name]
	if ok && (running.handle.Exited() || running.outdated()) {
		if err := f.endBundleLocked(context.Background(), m.name); err != nil {
			return nil, err
		}
		ok = false
	}
	if !ok {
		var err error
		running, err = f.startBundleLocked(m.name)
		// errBundleModuleNotAvailable covers every case where bundle loading
		// could not be attempted (no runtime, no bundle directory, no matching
		// name). Any other error is a specific failure and is returned as is.
		if errors.Is(err, errBundleModuleNotAvailable) {
			return nil, fmt.Errorf("module %s not found in registry and not a built-in module", m.name)
		}
		if err != nil {
			return nil, err
		}
		f.bundleHandles[m.name] = running
	}
	m.current.Store(running)
	return running, nil
}

// StartUsedModule returns why the installed bundle module name does not run,
// and nil when it runs. It starts the module when no process of the installed
// version runs. A module that this factory was never asked for is not started,
// because some bundles hold no module process: the answer is nil then.
func (f *ModuleFactory) StartUsedModule(name string) error {
	f.mu.RLock()
	_, used := f.usedBundles[name]
	f.mu.RUnlock()
	if !used {
		return nil
	}
	_, err := f.LoadModule(name)
	return err
}

// TakeOverUse makes the bundle modules that from was asked for count as asked
// for here, for StartUsedModule. It starts none of them.
func (f *ModuleFactory) TakeOverUse(from *ModuleFactory) {
	from.mu.RLock()
	used := maps.Clone(from.usedBundles)
	from.mu.RUnlock()

	f.mu.Lock()
	defer f.mu.Unlock()
	maps.Copy(f.usedBundles, used)
}

// ReplaceModule runs swap, which replaces the installed files of the bundle
// module name, while no process of that module runs and none can start. It
// waits for the running calls of the module, at most replaceDrainTimeout and
// no longer than ctx, stops the process and then calls swap. The next use of
// the module starts from the files that are there then, also when swap failed.
//
// When the calls do not finish in time, or the factory is closed during the
// wait, the process keeps serving, swap is not called and ErrModuleBusy is
// returned.
//
// The factory is locked for the whole time, so LoadModule and GetLoadedModules
// wait for every module, built-in ones too, until the call ends or gives up.
// A call to a bundle module whose process runs does not wait.
func (f *ModuleFactory) ReplaceModule(ctx context.Context, name string, swap func() error) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if err := f.endBundleLocked(ctx, name); err != nil {
		return err
	}
	return swap()
}

// endBundleLocked waits for the running calls of the module name, at most
// replaceDrainTimeout, and stops its process. When the calls do not finish, or
// the factory is closed during the wait, the process goes on and the error
// wraps ErrModuleBusy.
//
// Callers must hold f.mu.
func (f *ModuleFactory) endBundleLocked(ctx context.Context, name string) error {
	running, ok := f.bundleHandles[name]
	if !ok {
		return nil
	}
	drainCtx, cancel := context.WithTimeout(ctx, replaceDrainTimeout)
	defer cancel()
	stop := context.AfterFunc(f.lifetime, cancel)
	defer stop()
	if err := running.drain(drainCtx); err != nil {
		return fmt.Errorf("%w: %w", ErrModuleBusy, err)
	}
	f.stopBundleHandleLocked(name)
	return nil
}

// Close stops every module process of this factory, and no module process
// starts after it. All processes are stopped at the same time: each may finish
// its running calls until ctx ends, or replaceDrainTimeout is over, and is
// killed then. Built-in modules stay usable. It may be called more than once.
func (f *ModuleFactory) Close(ctx context.Context) {
	f.endLifetime()

	f.mu.Lock()
	defer f.mu.Unlock()

	drainCtx, cancel := context.WithTimeout(ctx, replaceDrainTimeout)
	defer cancel()
	var stopped sync.WaitGroup
	for name, running := range f.bundleHandles {
		delete(f.bundleHandles, name)
		stopped.Add(1)
		go func() {
			defer stopped.Done()
			if err := running.drain(drainCtx); err != nil {
				f.logger.Warn("killing a module process that is still serving a call", "module", logging.SanitizeLogValue(name))
				running.refuse()
			}
			// Its error is always nil.
			_ = f.moduleRuntime.StopContext(drainCtx, running.handle)
		}()
	}
	stopped.Wait()
}
