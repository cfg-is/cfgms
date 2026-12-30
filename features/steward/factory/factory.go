// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package factory provides module instantiation and lifecycle management for steward.
//
// This package handles dynamic loading of CFGMS modules and manages their lifecycle
// within the steward. It supports built-in modules, plugin-based modules, and
// validates that all modules implement the required ConfigState interface.
//
// The factory uses a registry-based approach where modules are discovered first,
// then loaded on-demand when needed for resource execution. This provides
// efficient memory usage and allows for graceful error handling per configuration.
//
// Basic usage:
//
//	// Create factory with discovered modules
//	registry := discovery.ModuleRegistry{...}
//	errorConfig := config.ErrorHandlingConfig{...}
//	factory := factory.New(registry, errorConfig)
//
//	// Load a module on-demand
//	module, err := factory.LoadModule("directory")
//	if err != nil {
//		log.Printf("Failed to load module: %v", err)
//	}
//
//	// Check loaded modules
//	loadedNames := factory.GetLoadedModules()
//
// Error handling follows the steward's error handling configuration:
//   - continue, warn: log the module and the reason at Warn, and return an
//     error that wraps ErrModuleLoadSkipped and the reason
//   - fail: return the load error
package factory

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/features/modules/adapter"
	acme_module "github.com/cfgis/cfgms/features/modules/extended/acme"
	activedirectory_module "github.com/cfgis/cfgms/features/modules/extended/activedirectory"
	github_runner_module "github.com/cfgis/cfgms/features/modules/extended/github_runner"
	"github.com/cfgis/cfgms/features/modules/hyperv"
	cert_trust_module "github.com/cfgis/cfgms/features/modules/stdlib/cert_trust"
	"github.com/cfgis/cfgms/features/modules/stdlib/file"
	"github.com/cfgis/cfgms/features/modules/stdlib/firewall"
	hostname_module "github.com/cfgis/cfgms/features/modules/stdlib/hostname"
	package_module "github.com/cfgis/cfgms/features/modules/stdlib/package"
	"github.com/cfgis/cfgms/features/modules/stdlib/patch"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	time_module "github.com/cfgis/cfgms/features/modules/stdlib/time"
	user_module "github.com/cfgis/cfgms/features/modules/stdlib/user"
	"github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/discovery"
	"github.com/cfgis/cfgms/features/steward/modules/install"
	moduleruntime "github.com/cfgis/cfgms/features/steward/modules/runtime"
	"github.com/cfgis/cfgms/pkg/logging"
	maintinterfaces "github.com/cfgis/cfgms/pkg/maintenance/interfaces"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// ModuleFactory manages module instantiation and lifecycle for the steward.
//
// The factory provides on-demand loading of modules from the discovery registry,
// caches loaded instances for reuse, handles errors according to the configured
// error handling policy, and implements centralized logging injection.
//
// A ModuleFactory is safe for concurrent use. A single factory is shared by all
// steward call paths (convergence, command handlers, the Tier-2 observe sweep),
// and command handlers run one goroutine per command, so every access to the
// mutable fields below must hold mu. Unsynchronized map access here would be a
// concurrent map read/write — a fatal, unrecoverable process abort.
type ModuleFactory struct {
	// mu guards all mutable factory state: instances, injectionStatus,
	// stewardID, loggerProvider, secretStore, gate and bundleHandles. registry,
	// config, lifetime and endLifetime are immutable after construction and may
	// be used without holding mu.
	mu sync.RWMutex

	// registry contains information about discovered modules
	registry discovery.ModuleRegistry

	// instances caches loaded module instances for reuse. Guarded by mu.
	instances map[string]modules.Module

	// config defines error handling behavior
	config config.ErrorHandlingConfig

	// stewardID identifies the steward this factory belongs to. Guarded by mu.
	stewardID string

	// logger is the factory's own operational logger. Set at construction and
	// never reassigned; logging.Logger implementations are safe for concurrent use.
	logger logging.Logger

	// loggerProvider creates loggers for module injection. Guarded by mu.
	loggerProvider modules.LoggerProvider

	// secretStore is injected into modules that implement SecretStoreInjectable.
	// Guarded by mu.
	secretStore secretsif.SecretStore

	// credentialClient is injected into modules that implement
	// CredentialClientInjectable (Issue #5555).
	credentialClient modules.CredentialClient

	// gate is the maintenance gate injected into the patch module for reboot-window
	// enforcement. When nil, the patch module uses the fail-closed default (nil manager → deny).
	// Guarded by mu.
	gate maintinterfaces.Gate

	// injectionStatus tracks logger injection status for each module. Guarded by mu.
	injectionStatus map[string]modules.LoggerInjectionStatus

	// moduleRuntime starts and stops out-of-process installed-bundle modules
	// (Issue #4410). Nil disables bundle loading entirely: LoadModule then
	// behaves exactly as it did before bundle support existed — only built-in
	// modules resolve. Guarded by mu. Set via SetModuleRuntime.
	moduleRuntime *moduleruntime.ModuleRuntime

	// moduleTrustMode and additionalPublishers are steward.cfg's
	// module_trust.mode / module_trust.additional_publishers, forwarded
	// unmodified to every ModuleRuntime.Start call made by this factory. Set
	// alongside moduleRuntime by SetModuleRuntime. Guarded by mu.
	moduleTrustMode      config.ModuleTrustMode
	additionalPublishers []string

	// bundleHandles tracks every module process this factory runs, keyed by
	// module name, so that UnloadModule, UnloadAllModules, ReplaceModule and
	// Close can stop it. Guarded by mu.
	bundleHandles map[string]*runningBundle

	// usedBundles holds the names of the installed bundle modules a caller asked
	// for, also when their process did not start. Guarded by mu.
	usedBundles map[string]struct{}

	// lifetime ends when Close is called: after that no module process starts.
	lifetime    context.Context
	endLifetime context.CancelFunc

	// onBundleWait, when set, is called by each call that has to wait for f.mu
	// to get its module process (test seam).
	onBundleWait func()
}

// New creates a new ModuleFactory instance with the provided registry and error configuration.
//
// The factory will use the registry to locate modules when loading and apply
// the error configuration to determine how to handle loading failures.
func New(registry discovery.ModuleRegistry, errorConfig config.ErrorHandlingConfig, logger logging.Logger) *ModuleFactory {
	if logger == nil {
		logger = logging.NewNoopLogger()
	}
	lifetime, endLifetime := context.WithCancel(context.Background())
	return &ModuleFactory{
		registry:        registry,
		instances:       make(map[string]modules.Module),
		config:          errorConfig,
		stewardID:       "unknown", // Will be set by steward during initialization
		logger:          logger,
		injectionStatus: make(map[string]modules.LoggerInjectionStatus),
		bundleHandles:   make(map[string]*runningBundle),
		usedBundles:     make(map[string]struct{}),
		lifetime:        lifetime,
		endLifetime:     endLifetime,
	}
}

// NewWithStewardID creates a new ModuleFactory with a specific steward ID and logging capability.
//
// This constructor enables centralized logging from the moment of factory creation.
func NewWithStewardID(registry discovery.ModuleRegistry, errorConfig config.ErrorHandlingConfig, stewardID string, logger logging.Logger) *ModuleFactory {
	if logger == nil {
		logger = logging.NewNoopLogger()
	}
	lifetime, endLifetime := context.WithCancel(context.Background())
	factory := &ModuleFactory{
		registry:        registry,
		instances:       make(map[string]modules.Module),
		config:          errorConfig,
		stewardID:       stewardID,
		logger:          logger,
		injectionStatus: make(map[string]modules.LoggerInjectionStatus),
		bundleHandles:   make(map[string]*runningBundle),
		usedBundles:     make(map[string]struct{}),
		lifetime:        lifetime,
		endLifetime:     endLifetime,
	}

	// Create a logger provider for this steward
	factory.loggerProvider = &StewardLoggerProvider{
		stewardID: stewardID,
	}

	return factory
}

// LoadModule dynamically loads a module from the given path and name.
//
// Module loading follows this priority:
//  1. Return cached instance if already loaded
//  2. Load from registry path if module is discovered
//  3. Fall back to built-in modules if not in registry
//
// This allows built-in modules (file, directory, firewall, etc.) to work
// even when no external modules are discovered on the filesystem.
//
// LoadModule is safe for concurrent use: the whole load is serialized under mu
// so that a cache hit, module construction, dependency injection and the cache
// write are atomic with respect to other callers. Serializing construction also
// guarantees every caller receives the same cached instance for a given name.
func (f *ModuleFactory) LoadModule(moduleName string) (modules.Module, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	// Check if module is already loaded. A bundle module without a process of
	// the installed bundle is started here, so that a start failure is returned.
	if instance, exists := f.instances[moduleName]; exists {
		if bm, ok := instance.(*bundleModule); ok {
			if _, err := f.runningBundleLocked(bm); err != nil {
				return nil, err
			}
		}
		return instance, nil
	}

	var instance modules.Module
	var err error

	// Built-in modules are tried first and win on a name collision with an
	// installed bundle. When no built-in matches, LoadModule falls back to an
	// installed out-of-process bundle module (Issue #4410): resolved and
	// started by startBundleLocked (ModuleRuntime.Start fork/execs the module
	// binary, enforces publisher trust, and completes the gRPC handshake), and
	// returned as a bundleModule so the convergence loop cannot tell it apart
	// from a built-in. Bundle loading is a no-op
	// (always "not found") until SetModuleRuntime has been called and a
	// matching installed bundle exists on disk.
	instance, err = f.loadBuiltinModule(moduleName)
	if err != nil {
		bm := &bundleModule{factory: f, name: moduleName}
		if _, bundleErr := f.runningBundleLocked(bm); bundleErr != nil {
			return nil, bundleErr
		}
		instance = bm
	}

	// Validate the module implements the required interface
	if err := f.ValidateModuleInterface(instance); err != nil {
		return nil, fmt.Errorf("module %s interface validation failed: %w", moduleName, err)
	}

	// Attempt logger injection if supported
	f.attemptLoggerInjection(instance, moduleName)

	// Attempt secret store injection if supported
	f.attemptSecretStoreInjection(instance, moduleName)

	// Cache the instance
	f.instances[moduleName] = instance

	return instance, nil
}

// builtinModuleConstructors maps module names to their zero-argument constructors.
// The "directory" name is retained as an alias for the merged file module so that
// existing cfg files using type: directory continue to work without migration.
// Note: "hyperv", "patch" and "activedirectory" are intentionally absent — they are
// handled separately by newHypervModule / newPatchModule (which wire the durable
// provision store / maintenance gate) and newActiveDirectoryModule (which wires the
// factory logger), and are early-returned in loadBuiltinModule.
var builtinModuleConstructors = map[string]func() modules.Module{
	"acme":          func() modules.Module { return acme_module.New() },
	"cert_trust":    func() modules.Module { return cert_trust_module.New() },
	"directory":     func() modules.Module { return file.New() }, // merged into file module (type: directory)
	"file":          func() modules.Module { return file.New() },
	"firewall":      func() modules.Module { return firewall.New() },
	"github_runner": func() modules.Module { return github_runner_module.New() },
	"hostname":      func() modules.Module { return hostname_module.New() },
	"package":       func() modules.Module { return package_module.New() },
	"script":        func() modules.Module { return script.New() },
	"time":          func() modules.Module { return time_module.New() },
	"user":          func() modules.Module { return user_module.New() },
}

// loadBuiltinModule creates a new instance of a built-in module.
// The hyperv module is handled specially so a durable provision store can be
// wired via the factory logger (required for the fallback warn path).
// The patch module is handled specially so the maintenance gate can be injected.
//
// Callers must hold f.mu (it reads f.gate and f.stewardID via newPatchModule).
func (f *ModuleFactory) loadBuiltinModule(moduleName string) (modules.Module, error) {
	if moduleName == "hyperv" {
		return f.newHypervModule(), nil
	}
	if moduleName == "patch" {
		return f.newPatchModule(), nil
	}
	if moduleName == "activedirectory" {
		return f.newActiveDirectoryModule(), nil
	}
	ctor, ok := builtinModuleConstructors[moduleName]
	if !ok {
		return nil, fmt.Errorf("unknown built-in module: %s", moduleName)
	}
	return ctor(), nil
}

// errBundleModuleNotAvailable is returned by startBundleLocked whenever bundle
// loading cannot even be attempted — no runtime configured, no installed-
// bundle directory, or no bundle matching the requested name while every
// installed bundle was readable. LoadModule folds
// every case of this error into the same "not found" message it has always
// returned, so a steward with no bundles behaves exactly as it did before
// bundle support existed.
var errBundleModuleNotAvailable = fmt.Errorf("no installed bundle module available")

// installedModulesWindowsRoot and installedModulesUnixRoot are the platform
// roots the steward installers lay module bundles under (Issue #4410). Each
// installed bundle lives in its own <name>/ subdirectory beneath this root —
// the shape bundle.DiscoverInstalled expects — which Issue #4425 defines as
// the on-disk installed-bundle layout.
//
// Verified against the installers directly, not inferred:
//   - build/windows/cfgms-steward.wxs nests StandardDirectory
//     "ProgramFiles64Folder" -> Directory "CFGMSDIR" (Name="CFGMS") ->
//     Directory "MODULESDIR" (Name="modules"), i.e.
//     C:\Program Files\CFGMS\modules\.
//   - build/darwin/build-pkg.sh sets
//     MODULES_PAYLOAD_DIR="$PAYLOAD_DIR/usr/local/lib/cfgms/modules", and the
//     Linux packaging payload uses the same /usr/local/lib/cfgms/modules path.
//
// Neither installer stages the <name>/ per-bundle subdirectory today — see
// Issue #4410's Out of Scope — so until installer staging lands, this root is
// exercised by test fixtures only.
const (
	installedModulesWindowsRoot = `C:\Program Files\CFGMS\modules`
	installedModulesUnixRoot    = `/usr/local/lib/cfgms/modules`
)

// installedModulesBundleDirEnvVar overrides defaultInstalledModulesRoot's
// platform default, for test isolation only. Mirrors
// CFGMS_HYPERV_PROVISION_STORE_DIR's role for defaultHypervProvisionStoreDir.
const installedModulesBundleDirEnvVar = "CFGMS_MODULE_BUNDLE_DIR"

// defaultInstalledModulesRoot returns the platform-specific installed-bundle
// discovery root.
func defaultInstalledModulesRoot() string {
	if override := os.Getenv(installedModulesBundleDirEnvVar); override != "" {
		return override
	}
	if runtime.GOOS == "windows" {
		return installedModulesWindowsRoot
	}
	return installedModulesUnixRoot
}

// SetModuleRuntime wires the module runtime used to start installed bundle
// modules, and the trust policy every ModuleRuntime.Start call through this
// factory enforces. Follows the SetSecretStore / SetMaintenanceGate pattern:
// call before the first LoadModule for an installed-bundle name. A nil rt
// disables bundle loading entirely — LoadModule then behaves exactly as it did
// before bundle support existed.
//
// mode and additionalPublishers are steward.cfg's module_trust.mode and
// module_trust.additional_publishers. Callers must forward the configured
// value, never hardcode one: mode "controller" (the default) makes
// StewardTrustEnforcer.VerifyForLoad a no-op, so hardcoding it here would
// disable strict verification unconditionally for every bundle this factory
// ever loads.
func (f *ModuleFactory) SetModuleRuntime(rt *moduleruntime.ModuleRuntime, mode config.ModuleTrustMode, additionalPublishers []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.moduleRuntime = rt
	f.moduleTrustMode = mode
	f.additionalPublishers = additionalPublishers
}

// startBundleLocked resolves moduleName to an installed bundle, starts it
// through f.moduleRuntime, and wraps the returned handle's gRPC client in
// adapter.Client.
//
// Binary paths recorded in an installed bundle stay root-relative; the bundle
// carries its InstallRoot (set by bundle.DiscoverInstalled) and
// ModuleRuntime.Start resolves and re-verifies the binary against it right
// before exec. Before starting, the module's directory and its parent root must
// pass install.CheckProtectedTree.
//
// Callers must hold f.mu (it reads f.moduleRuntime / f.moduleTrustMode /
// f.additionalPublishers and writes f.usedBundles).
func (f *ModuleFactory) startBundleLocked(moduleName string) (*runningBundle, error) {
	if f.moduleRuntime == nil {
		return nil, errBundleModuleNotAvailable
	}

	root := defaultInstalledModulesRoot()
	if _, statErr := os.Stat(root); errors.Is(statErr, os.ErrNotExist) {
		return nil, errBundleModuleNotAvailable
	}

	installed, discErr := bundle.DiscoverInstalled(root)
	ib, ok := installed[moduleName]
	if !ok {
		if discErr != nil {
			// The failure may be this module's or a sibling's: a bundle that
			// cannot be read has no trustworthy name, so report it as such.
			return nil, &loadReasonError{root: root, cause: fmt.Errorf(
				"module %s not found; installed module bundles that could not be read: %w", moduleName, discErr)}
		}
		return nil, errBundleModuleNotAvailable
	}
	f.usedBundles[moduleName] = struct{}{}

	// The installed tree must be writable by administrators only, or a binary
	// could be swapped between the pre-exec re-hash and exec. The module's own
	// directory and the root it sits in are both checked; a violation is a
	// refusal, with the reason (never a path from the tree) logged.
	for _, tree := range []struct{ dir, refusal string }{
		{ib.Root, "installation tree of module %q is not protected: %w"},
		// The root check walks every installed bundle, so a sibling can fail it.
		{root, "module %q is not loaded because the modules directory, or another module in it, is not protected: %w"},
	} {
		if err := install.CheckProtectedTree(tree.dir); err != nil {
			f.logger.Warn("refusing to load module bundle: installation tree is not protected",
				"module", logging.SanitizeLogValue(moduleName), "error", logging.SanitizeLogValue(err.Error()))
			return nil, fmt.Errorf(tree.refusal, moduleName, err)
		}
	}

	// module_trust.mode: bypass disables all publisher-signature verification
	// (StewardTrustEnforcer.VerifyForLoad is a no-op for it). A mode that turns
	// off a trust check must be visible in the log, not silent — this is the
	// one point in the load path that knows both the configured mode and the
	// bundle being loaded.
	if f.moduleTrustMode == config.ModuleTrustModeBypass {
		f.logger.Warn("loading module bundle with module_trust.mode=bypass: signature verification disabled",
			"module", moduleName, "mode", string(f.moduleTrustMode))
	}

	if f.lifetime.Err() != nil {
		return nil, ErrFactoryClosed
	}
	// Read before the start: Start verifies the tree against ib.Bundle, so a
	// process that starts belongs to this manifest.
	manifest := readManifest(ib.Root)
	handle, err := f.moduleRuntime.Start(ib.Bundle, f.moduleTrustMode, f.additionalPublishers)
	if err != nil {
		return nil, &loadReasonError{root: root, cause: fmt.Errorf("start bundle module %q: %w", moduleName, err)}
	}

	return &runningBundle{
		handle: handle, client: adapter.NewClient(handle.Client, moduleName),
		installRoot: ib.Root, manifest: manifest,
	}, nil
}

// loadReasonError is a load error whose text names paths relative to the
// installation root and stays on one line: it reaches the controller, which has
// no use for the endpoint's absolute paths. The cause stays available to
// errors.Is and errors.As.
type loadReasonError struct {
	cause error
	root  string
}

func (e *loadReasonError) Error() string {
	root := filepath.Clean(e.root)
	return strings.NewReplacer(
		root+string(filepath.Separator), "",
		root, "the modules directory",
		"\n", "; ",
	).Replace(e.cause.Error())
}

func (e *loadReasonError) Unwrap() error { return e.cause }

// newPatchModule constructs the patch module and injects the production
// GateWindowAdapter when a maintenance gate is available. When no gate has been
// set (f.gate == nil), the patch module starts without a window manager; any
// patch config that declares a maintenance.window will then be denied fail-closed.
//
// Callers must hold f.mu (it reads f.gate and f.stewardID).
func (f *ModuleFactory) newPatchModule() modules.Module {
	m := patch.New()
	if f.gate == nil {
		return m
	}
	pm, ok := m.(*patch.PatchModule)
	if !ok {
		f.logger.Warn("patch: cannot inject window manager: unexpected module type")
		return m
	}
	pm.SetWindowManager(patch.NewGateWindowAdapter(f.gate, f.stewardID))
	pm.SetDeviceID(f.stewardID)
	return m
}

// activeDirectoryDeclared is the one declared-set holder every activedirectory
// module instance in the process shares. The executor's factory and the
// observe sweep's factory each create their own instance; the executor hands
// the declared set to its instance (modules.DeclaredResourceAware), and the
// sweep's instance reads it through this holder to mark managed objects.
var activeDirectoryDeclared = activedirectory_module.NewDeclaredSet()

// newActiveDirectoryModule constructs the activedirectory module with the
// factory's own logger. The module has no SetLogger method (it does not
// implement modules.LoggingInjectable), so attemptLoggerInjection would no-op
// on it; passing the logger through the constructor is the only way it
// reaches the module. The module authenticates through the Windows system
// context rather than a stored credential, so no secret store is wired here.
// Every instance gets the shared declared-set holder and the durable binding
// store under defaultActiveDirectoryStateDir().
//
// Callers must hold f.mu (it reads f.logger).
func (f *ModuleFactory) newActiveDirectoryModule() modules.Module {
	m := activedirectory_module.New(f.logger,
		activedirectory_module.WithDeclaredSet(activeDirectoryDeclared),
		activedirectory_module.WithBindingStore(activedirectory_module.NewFileBindingStore(defaultActiveDirectoryStateDir())),
	)
	f.attemptCredentialClientInjection(m, "activedirectory")
	return m
}

// defaultActiveDirectoryStateDir returns the directory of the activedirectory
// module's durable state (its resource-to-objectGUID bindings). Mirrors
// defaultHypervProvisionStoreDir. CFGMS_ACTIVEDIRECTORY_STATE_DIR overrides
// the default for test isolation.
func defaultActiveDirectoryStateDir() string {
	if override := os.Getenv("CFGMS_ACTIVEDIRECTORY_STATE_DIR"); override != "" {
		return override
	}
	switch runtime.GOOS {
	case "windows":
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = `C:\ProgramData`
		}
		return filepath.Join(programData, "cfgms", "steward", "activedirectory")
	case "darwin":
		home, _ := os.UserHomeDir()
		if home == "" {
			home = "/tmp"
		}
		return filepath.Join(home, "Library", "Application Support", "cfgms", "steward", "activedirectory")
	default:
		return "/var/lib/cfgms/steward/activedirectory"
	}
}

// SetCredentialClient sets the controller credential client injected into
// modules that implement modules.CredentialClientInjectable (Issue #5555). Must
// be called before the first LoadModule("activedirectory"). Parallels
// SetSecretStore.
func (f *ModuleFactory) SetCredentialClient(client modules.CredentialClient) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.credentialClient = client
}

// attemptCredentialClientInjection injects the credential client into a module
// that supports it. A module without the interface, or a factory without a
// client, is left untouched.
//
// Callers must hold f.mu (it reads f.credentialClient).
func (f *ModuleFactory) attemptCredentialClientInjection(instance modules.Module, moduleName string) {
	injectable, ok := instance.(modules.CredentialClientInjectable)
	if !ok || f.credentialClient == nil {
		return
	}
	if err := injectable.SetCredentialClient(f.credentialClient); err != nil {
		f.logger.Warn("failed to inject credential client into module", "module", moduleName)
	}
}

// SetMaintenanceGate sets the maintenance gate used by the patch module for
// reboot-window enforcement. Must be called before the first LoadModule("patch")
// for the gate to take effect. Parallels SetSecretStore.
func (f *ModuleFactory) SetMaintenanceGate(gate maintinterfaces.Gate) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gate = gate
}

// newHypervModule constructs the hyperv module with a durable provision store.
// If the store cannot be created (e.g. the path is not writable on this boot),
// it falls back to the module's built-in in-memory store — steward startup
// never crashes over a non-critical store init failure.
//
// Callers must hold f.mu (invoked from the LoadModule critical section).
func (f *ModuleFactory) newHypervModule() modules.Module {
	store := f.newHypervProvisionStore()
	if store == nil {
		// Fallback: hyperv.New() defaults to an in-memory provision store.
		// Provisioning is non-durable for this boot (the Warn was already
		// emitted by newHypervProvisionStore).
		return hyperv.New(hyperv.NewDefaultDetector())
	}
	return hyperv.New(hyperv.NewDefaultDetector(), hyperv.WithProvisionStore(store))
}

// newHypervProvisionStore attempts to construct the durable, flatfile-backed
// provision store rooted at defaultHypervProvisionStoreDir(). On success it
// returns the durable store. If construction fails (e.g. the path is not
// writable on this boot) it logs a Warn and returns nil, signalling
// newHypervModule to fall back to the module's in-memory store. Returning nil
// (rather than crashing) keeps steward startup resilient to a non-critical
// store init failure; the tradeoff is that provision records are not durable
// for that boot.
func (f *ModuleFactory) newHypervProvisionStore() hyperv.ProvisionStore {
	root := defaultHypervProvisionStoreDir()
	store, err := hyperv.NewFlatFileProvisionStore(root)
	if err != nil {
		f.logger.Warn("hyperv: durable provision store unavailable; using in-memory fallback for this boot",
			"root", root, "error", err)
		return nil
	}
	return store
}

// defaultHypervProvisionStoreDir returns the platform-specific directory for
// the hyperv module's durable provision store. Mirrors defaultCertStoreDir in
// cmd/steward/main.go (same switch shape, same ProgramData/Library fallbacks).
// CFGMS_HYPERV_PROVISION_STORE_DIR overrides the default for test isolation.
func defaultHypervProvisionStoreDir() string {
	if override := os.Getenv("CFGMS_HYPERV_PROVISION_STORE_DIR"); override != "" {
		return override
	}
	switch runtime.GOOS {
	case "windows":
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = `C:\ProgramData`
		}
		return filepath.Join(programData, "cfgms", "steward", "hyperv", "provisions")
	case "darwin":
		home, _ := os.UserHomeDir()
		if home == "" {
			home = "/tmp"
		}
		return filepath.Join(home, "Library", "Application Support", "cfgms", "steward", "hyperv", "provisions")
	default:
		return "/var/lib/cfgms/steward/hyperv/provisions"
	}
}

// defaultModuleRuntimeDir returns the platform-specific directory the steward
// module runtime creates its module sockets under. Mirrors
// defaultHypervProvisionStoreDir's switch shape (same ProgramData/Library
// fallbacks). CFGMS_MODULE_RUNTIME_DIR overrides the default for test
// isolation.
func defaultModuleRuntimeDir() string {
	if override := os.Getenv("CFGMS_MODULE_RUNTIME_DIR"); override != "" {
		return override
	}
	switch runtime.GOOS {
	case "windows":
		programData := os.Getenv("ProgramData")
		if programData == "" {
			programData = `C:\ProgramData`
		}
		return filepath.Join(programData, "cfgms", "steward", "modules", "run")
	case "darwin":
		home, _ := os.UserHomeDir()
		if home == "" {
			home = "/tmp"
		}
		return filepath.Join(home, "Library", "Application Support", "cfgms", "steward", "modules", "run")
	default:
		return "/var/lib/cfgms/steward/modules/run"
	}
}

// NewDefaultModuleRuntime constructs a ModuleRuntime rooted at the platform-
// default module-socket directory (defaultModuleRuntimeDir). Every production
// ModuleFactory construction site passes this to SetModuleRuntime; tests
// construct their own moduleruntime.NewModuleRuntime(t.TempDir()) instead, so
// test sockets never collide with (or require) the real platform directory.
func NewDefaultModuleRuntime() *moduleruntime.ModuleRuntime {
	return moduleruntime.NewModuleRuntime(defaultModuleRuntimeDir())
}

// ValidateModuleInterface ensures the module implements the required Module interface.
func (f *ModuleFactory) ValidateModuleInterface(module interface{}) error {
	if _, ok := module.(modules.Module); !ok {
		return fmt.Errorf("module does not implement Module interface")
	}
	return nil
}

// ErrModuleLoadSkipped marks a module load failure that the configured
// module_load_failure policy (continue or warn) lets the run continue past. It
// is always wrapped together with the reason the module did not load.
var ErrModuleLoadSkipped = errors.New("module loading failed but continuing per configuration")

// CreateModuleInstance loads the specified module and applies the configured
// module_load_failure policy to a failure. Under continue and warn it logs the
// module and the reason and returns an error that wraps ErrModuleLoadSkipped;
// under any other policy it returns the load error as it is. The module is
// never nil when the error is nil.
func (f *ModuleFactory) CreateModuleInstance(moduleName string) (modules.Module, error) {
	instance, err := f.LoadModule(moduleName)
	if err == nil {
		return instance, nil
	}
	switch f.config.ModuleLoadFailure {
	case config.ActionContinue, config.ActionWarn:
		f.logger.Warn("module could not be loaded; its resources are not applied",
			"module", logging.SanitizeLogValue(moduleName),
			"error", logging.SanitizeLogValue(err.Error()))
		return nil, fmt.Errorf("%w: %w", ErrModuleLoadSkipped, err)
	default:
		return nil, err
	}
}

// GetLoadedModules returns a list of currently loaded module names
func (f *ModuleFactory) GetLoadedModules() []string {
	f.mu.RLock()
	defer f.mu.RUnlock()

	modules := make([]string, 0, len(f.instances))
	for name := range f.instances {
		modules = append(modules, name)
	}
	return modules
}

// RegisterModule adds or replaces a module instance in the cache.
// Subsequent calls to LoadModule or CreateModuleInstance for name will return mod.
// Used in tests to inject real test implementations and in production to pre-wire
// modules that need special construction (e.g. modules with injected dependencies).
func (f *ModuleFactory) RegisterModule(name string, mod modules.Module) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.instances[name] = mod
}

// UnloadModule removes a module instance from the cache. If moduleName was
// loaded from an installed bundle, its out-of-process handle is stopped via
// f.moduleRuntime (ModuleRuntime.Stop) so the module process does not keep
// running after the factory has forgotten about it.
func (f *ModuleFactory) UnloadModule(moduleName string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.instances, moduleName)
	delete(f.usedBundles, moduleName)
	f.stopBundleHandleLocked(moduleName)
}

// UnloadAllModules removes all module instances from the cache and stops
// every out-of-process bundle handle this factory has started (Issue #4410) —
// the module-runtime half of steward shutdown: Steward.Stop calls this so no
// bundle module process outlives the steward process that started it.
func (f *ModuleFactory) UnloadAllModules() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.instances = make(map[string]modules.Module)
	clear(f.usedBundles)
	for name := range f.bundleHandles {
		f.stopBundleHandleLocked(name)
	}
}

// stopBundleHandleLocked stops and forgets the module process of moduleName,
// if one runs. Calls that have not begun are refused from then on. No-op when
// no process of moduleName runs.
//
// Callers must hold f.mu (reads/writes f.bundleHandles, reads f.moduleRuntime).
func (f *ModuleFactory) stopBundleHandleLocked(moduleName string) {
	running, ok := f.bundleHandles[moduleName]
	if !ok {
		return
	}
	delete(f.bundleHandles, moduleName)
	running.refuse()
	if f.moduleRuntime != nil {
		if err := f.moduleRuntime.Stop(running.handle); err != nil {
			f.logger.Warn("failed to stop bundle module", "module", logging.SanitizeLogValue(moduleName),
				"error", logging.SanitizeLogValue(err.Error()))
		}
	}
}

// GetModuleInfo returns information about a module from the registry
func (f *ModuleFactory) GetModuleInfo(moduleName string) (discovery.ModuleInfo, bool) {
	info, exists := f.registry[moduleName]
	return info, exists
}

// SetStewardID updates the steward ID for this factory and reinitializes the logger provider
func (f *ModuleFactory) SetStewardID(stewardID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stewardID = stewardID
	f.loggerProvider = &StewardLoggerProvider{
		stewardID: stewardID,
	}
}

// SetSecretStore sets the secret store for module injection.
func (f *ModuleFactory) SetSecretStore(store secretsif.SecretStore) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.secretStore = store
}

// attemptSecretStoreInjection tries to inject a secret store into a module if it supports injection.
//
// Callers must hold f.mu (it reads f.secretStore).
func (f *ModuleFactory) attemptSecretStoreInjection(instance modules.Module, moduleName string) {
	injectable, ok := instance.(modules.SecretStoreInjectable)
	if !ok || f.secretStore == nil {
		return
	}

	if err := injectable.SetSecretStore(f.secretStore); err != nil {
		// Log but don't fail - module can operate without secrets
		f.logger.Warn("failed to inject secret store into module", "module", moduleName, "error", err)
	}
}

// attemptLoggerInjection tries to inject a logger into a module if it supports injection.
//
// Callers must hold f.mu (it reads f.stewardID / f.loggerProvider and writes f.injectionStatus).
func (f *ModuleFactory) attemptLoggerInjection(instance modules.Module, moduleName string) {
	// Initialize injection status
	status := modules.LoggerInjectionStatus{
		ModuleName:     moduleName,
		StewardID:      f.stewardID,
		Injected:       false,
		SupportsInject: false,
		LoggerType:     "",
		LastInjected:   0,
		ErrorMessage:   "",
	}

	// Check if module supports logger injection
	injectable, supportsInjection := instance.(modules.LoggingInjectable)
	status.SupportsInject = supportsInjection

	if !supportsInjection {
		// Module doesn't support injection - this is fine, use default behavior
		f.injectionStatus[moduleName] = status
		return
	}

	// Module supports injection, attempt to inject logger
	if f.loggerProvider == nil {
		status.ErrorMessage = "no logger provider available"
		f.injectionStatus[moduleName] = status
		return
	}

	// Create logger for the module
	logger, err := f.loggerProvider.ForModule(moduleName, f.stewardID)
	if err != nil {
		status.ErrorMessage = fmt.Sprintf("failed to create logger: %v", err)
		f.injectionStatus[moduleName] = status
		return
	}

	// Inject the logger
	if err := injectable.SetLogger(logger); err != nil {
		status.ErrorMessage = fmt.Sprintf("failed to inject logger: %v", err)
		f.injectionStatus[moduleName] = status
		return
	}

	// Success!
	status.Injected = true
	status.LoggerType = fmt.Sprintf("%T", logger)
	status.LastInjected = time.Now().Unix()
	f.injectionStatus[moduleName] = status
}

// InjectLogger implements modules.CentralLoggingManager.InjectLogger
func (f *ModuleFactory) InjectLogger(module modules.Module, moduleName string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	injectable, supportsInjection := module.(modules.LoggingInjectable)
	if !supportsInjection {
		return false, nil // Not an error, just doesn't support injection
	}

	if f.loggerProvider == nil {
		return false, fmt.Errorf("no logger provider available")
	}

	logger, err := f.loggerProvider.ForModule(moduleName, f.stewardID)
	if err != nil {
		return false, fmt.Errorf("failed to create logger: %w", err)
	}

	if err := injectable.SetLogger(logger); err != nil {
		return false, fmt.Errorf("failed to inject logger: %w", err)
	}

	// Update injection status
	status := modules.LoggerInjectionStatus{
		ModuleName:     moduleName,
		StewardID:      f.stewardID,
		Injected:       true,
		SupportsInject: true,
		LoggerType:     fmt.Sprintf("%T", logger),
		LastInjected:   time.Now().Unix(),
		ErrorMessage:   "",
	}
	f.injectionStatus[moduleName] = status

	return true, nil
}

// GetModuleLogger implements modules.CentralLoggingManager.GetModuleLogger
func (f *ModuleFactory) GetModuleLogger(module modules.Module) (logging.Logger, bool) {
	injectable, supportsInjection := module.(modules.LoggingInjectable)
	if !supportsInjection {
		return nil, false
	}

	return injectable.GetLogger()
}

// ListModulesWithLoggers implements modules.CentralLoggingManager.ListModulesWithLoggers
func (f *ModuleFactory) ListModulesWithLoggers() map[string]modules.LoggerInjectionStatus {
	f.mu.RLock()
	defer f.mu.RUnlock()

	// Return a copy to prevent external modification
	result := make(map[string]modules.LoggerInjectionStatus)
	for name, status := range f.injectionStatus {
		result[name] = status
	}
	return result
}

// StewardLoggerProvider implements modules.LoggerProvider for steward-based logger creation
type StewardLoggerProvider struct {
	stewardID string
}

// ForModule creates a logger for a specific module
func (p *StewardLoggerProvider) ForModule(moduleName, stewardID string) (logging.Logger, error) {
	// Use the global logging provider to create module-specific loggers
	logger := logging.ForModule(moduleName)
	if logger == nil {
		return nil, fmt.Errorf("failed to create logger for module %s", moduleName)
	}

	// Add steward-specific context
	contextLogger := logger.WithField("steward_id", stewardID)
	contextLogger = contextLogger.WithField("component", moduleName)

	return contextLogger, nil
}

// ForComponent creates a logger for a specific component within a module
func (p *StewardLoggerProvider) ForComponent(moduleName, componentName, stewardID string) (logging.Logger, error) {
	// Use the global logging provider to create component-specific loggers
	logger := logging.ForComponent(fmt.Sprintf("%s.%s", moduleName, componentName))
	if logger == nil {
		return nil, fmt.Errorf("failed to create logger for component %s.%s", moduleName, componentName)
	}

	// Add steward-specific context
	contextLogger := logger.WithField("steward_id", stewardID)
	contextLogger = contextLogger.WithField("component", componentName)
	contextLogger = contextLogger.WithField("module", moduleName)

	return contextLogger, nil
}
