// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// This file provides the unified configuration executor.
//
// Executor owns the complete Get→Compare→Set→Verify workflow and is the single
// execution path for all steward operation modes (standalone and controller-connected).
package execution

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	stewardtypes "github.com/cfgis/cfgms/features/config/stewardtypes"
	"github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/discovery"
	"github.com/cfgis/cfgms/features/steward/factory"
	"github.com/cfgis/cfgms/features/steward/modules/install"
	moduleruntime "github.com/cfgis/cfgms/features/steward/modules/runtime"
	stewardtesting "github.com/cfgis/cfgms/features/steward/testing"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/modules/bundle"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// ExecutorConfig holds configuration for creating an Executor.
type ExecutorConfig struct {
	// TenantID for this steward (controller mode; may be empty in standalone mode)
	TenantID string

	// StewardID is the registered steward identity stamped into emitted LogEntry
	// events. Leave empty in standalone mode or when event emission is not configured.
	StewardID string

	// Logger for execution logging
	Logger logging.Logger

	// Factory is an optional pre-built module factory. When nil, NewExecutor creates
	// one with an empty registry and default error handling (all 7 built-in modules).
	Factory *factory.ModuleFactory

	// Comparator is an optional pre-built state comparator. When nil, NewExecutor
	// creates a default one.
	Comparator *stewardtesting.StateComparator

	// ErrorHandling controls resource failure behaviour. Zero value applies when
	// Factory is provided by the caller; defaults are used otherwise.
	ErrorHandling config.ErrorHandlingConfig

	// DriftMode controls how the executor responds to detected drift.
	// Defaults to DriftModeApply (current behavior) when not set.
	// Thread from controller-delivered cfg via SetDriftMode; never from local files.
	DriftMode config.DriftMode

	// SecretStore is the steward's secret store. When non-nil, NewExecutor injects
	// it into the default factory it creates so that modules implementing
	// SecretStoreInjectable (e.g. hyperv) receive the store before Configure runs.
	// Ignored when Factory is supplied — callers wiring their own factory are
	// responsible for injecting the secret store themselves.
	SecretStore secretsif.SecretStore

	// CredentialClient, when non-nil, is handed to the factory NewExecutor creates
	// so modules implementing CredentialClientInjectable can request controller-
	// issued initial passwords (Issue #5555).
	CredentialClient modules.CredentialClient

	// EventEmitter, when non-nil, receives convergence detection and outcome events.
	// Enqueue must never block the caller; the concrete implementation drops when full.
	EventEmitter EventEmitter

	// ModuleCallTimeoutSec is the per-call timeout (in seconds) applied individually
	// to each module.Get, module.Set, and verifyChanges invocation. Zero or negative
	// values default to 120 s. There is no "infinite" option — all module calls have
	// a finite deadline to prevent a hung module from wedging the convergence loop
	// (ADR-012 §7).
	ModuleCallTimeoutSec int

	// ModuleDNASnapshot is an optional shared module-DNA store (#2520). When set,
	// this executor records observed module state into it and reads from it in
	// CollectModuleDNAAttributes. The steward client passes ONE store into every
	// executor it builds so module DNA survives executor re-init on reconnect. Nil
	// gives the executor a private store (standalone / tests).
	ModuleDNASnapshot *ModuleDNASnapshot

	// ModuleRuntime, ModuleTrustMode and AdditionalPublishers wire installed
	// bundle module loading (Issue #4410) into the factory NewExecutor creates
	// when Factory is nil — the controller-connected steward's path
	// (features/steward/client.TransportClient sets no Factory field, so this
	// is the only way that path can ever load a bundle). Ignored when Factory
	// is supplied — callers wiring their own factory call SetModuleRuntime on
	// it themselves (see features/steward/steward.go's NewStandalone).
	ModuleRuntime        *moduleruntime.ModuleRuntime
	ModuleTrustMode      config.ModuleTrustMode
	AdditionalPublishers []string

	// ObserveLoader is the loader of the observe sweep, which runs module
	// processes of its own. When set, a required module that only the sweep uses
	// and that does not start is reported too.
	ObserveLoader ModuleStarter
}

// ModuleStarter starts the module name if its owner was asked for it before and
// no process of the installed version runs, and returns why it does not start.
// It is satisfied by *factory.ModuleFactory.
type ModuleStarter interface {
	StartUsedModule(name string) error
}

// Executor applies configurations using the unified Get→Compare→Set→Verify workflow.
// It serves both standalone mode (direct ExecuteConfiguration calls) and controller
// mode (ApplyConfiguration with raw config bytes in, ConfigStatusReport out).
type Executor struct {
	factory       *factory.ModuleFactory
	observeLoader ModuleStarter
	comparator    *stewardtesting.StateComparator
	config        config.ErrorHandlingConfig
	tenantID      string
	stewardID     string
	logger        logging.Logger

	// mu protects driftHandler and driftMode. Both can be written after construction
	// (controller delivers new cfg, tests replace the handler) while ExecuteResource
	// reads them concurrently from the monitor event loop.
	mu           sync.RWMutex
	driftHandler DriftEventHandler
	driftMode    config.DriftMode
	// moduleDriftModes overrides driftMode per module bundle name.
	moduleDriftModes map[string]config.DriftMode

	// moduleInstaller, when non-nil, pulls required_modules that are not installed
	// (Issue #4987). securityFailures remembers strict-mode verification refusals
	// per coordinate so convergence re-runs do not re-fetch until the next config
	// sync resets them through SetModuleInstaller. Both guarded by mu.
	moduleInstaller  ModuleInstaller
	securityFailures map[string]string

	// eventEmitter, when non-nil, receives convergence detection and outcome events
	// (ADR-012 §2). Enqueue is the only emitter call on the convergence goroutine;
	// the actual LogStream send runs on the emitter's own goroutine.
	eventEmitter EventEmitter

	// moduleCallTimeout is the per-call deadline applied to module.Get, module.Set,
	// and verifyChanges. Derived from ModuleCallTimeoutSec at construction; defaults
	// to 120 s when the config field is zero or negative (ADR-012 §7).
	moduleCallTimeout time.Duration

	// moduleDNA is the shared, process-stable module-DNA snapshot (#2520). Injected
	// via ExecutorConfig.ModuleDNASnapshot so it survives executor re-init on
	// reconnect; NewExecutor allocates a private one when none is supplied.
	moduleDNA *ModuleDNASnapshot

	// closed is set for good by Close; a closed executor starts no monitor.
	closed atomic.Bool

	// Monitor engine fields (Issue #2435). Protected by monitorMu except where noted.
	monitorFields
}

// NewExecutor creates an Executor. When cfg.Factory is nil, an empty registry and
// default error config are used (all 7 built-in modules available on demand).
func NewExecutor(cfg *ExecutorConfig) (*Executor, error) {
	if cfg.Logger == nil {
		return nil, fmt.Errorf("logger is required")
	}

	f := cfg.Factory
	comp := cfg.Comparator
	errCfg := cfg.ErrorHandling

	if f == nil {
		defaultErrCfg := config.ErrorHandlingConfig{
			ModuleLoadFailure:  config.ActionContinue,
			ResourceFailure:    config.ActionWarn,
			ConfigurationError: config.ActionFail,
		}
		// Empty registry — all 7 built-in modules are loaded on demand by the factory
		f = factory.New(discovery.ModuleRegistry{}, defaultErrCfg, cfg.Logger)
		errCfg = defaultErrCfg
		if cfg.CredentialClient != nil {
			f.SetCredentialClient(cfg.CredentialClient)
		}
		// Wire the secret store into the auto-created factory so modules that
		// implement SecretStoreInjectable (e.g. hyperv) receive it before
		// Configure runs. Without this, controller-connected stewards see
		// `secret store must be injected before Configure` on every secret-
		// using resource.
		if cfg.SecretStore != nil {
			f.SetSecretStore(cfg.SecretStore)
		}
		// Wire the module runtime (Issue #4410) so this auto-created factory —
		// the one the controller-connected steward actually uses — can resolve
		// installed bundle modules, not just built-ins. A nil ModuleRuntime is
		// safe: SetModuleRuntime(nil, ...) simply disables bundle loading,
		// matching LoadModule's pre-bundle-support behaviour.
		f.SetModuleRuntime(cfg.ModuleRuntime, cfg.ModuleTrustMode, cfg.AdditionalPublishers)
	}
	if comp == nil {
		comp = stewardtesting.NewStateComparator()
	}

	callTimeout := time.Duration(cfg.ModuleCallTimeoutSec) * time.Second
	if callTimeout <= 0 {
		callTimeout = 120 * time.Second
	}

	moduleDNA := cfg.ModuleDNASnapshot
	if moduleDNA == nil {
		moduleDNA = NewModuleDNASnapshot()
	}

	return &Executor{
		factory:           f,
		observeLoader:     cfg.ObserveLoader,
		comparator:        comp,
		config:            errCfg,
		tenantID:          cfg.TenantID,
		stewardID:         cfg.StewardID,
		logger:            cfg.Logger,
		driftMode:         cfg.DriftMode,
		eventEmitter:      cfg.EventEmitter,
		moduleCallTimeout: callTimeout,
		moduleDNA:         moduleDNA,
	}, nil
}

// SetDriftEventHandler registers a callback invoked when the Compare step detects
// drift on a managed resource, before Set corrects it. Pass nil to remove a handler.
func (e *Executor) SetDriftEventHandler(handler DriftEventHandler) {
	e.mu.Lock()
	e.driftHandler = handler
	e.mu.Unlock()
}

// SetModuleInstaller registers the installer ApplyConfiguration uses to pull
// required_modules that are not installed. Pass nil (standalone) to disable
// pulling. Calling it also forgets earlier security refusals, so call it once
// per synced configuration.
func (e *Executor) SetModuleInstaller(installer ModuleInstaller) {
	e.mu.Lock()
	e.moduleInstaller = installer
	e.securityFailures = nil
	e.mu.Unlock()
}

// SetDriftMode updates the executor's drift mode. Call this when the
// controller delivers a new cfg with an updated drift_mode field.
// An empty string is treated as DriftModeApply (default behavior).
func (e *Executor) SetDriftMode(mode config.DriftMode) {
	e.mu.Lock()
	e.driftMode = mode
	e.mu.Unlock()
}

// SetModuleDriftModes replaces the per-module drift mode overrides, keyed by
// module bundle name. Resolution goes through config.EffectiveDriftMode, so an
// unknown override value fails safe to monitor. Controller-delivered cfg only.
func (e *Executor) SetModuleDriftModes(modes map[string]config.DriftMode) {
	var copied map[string]config.DriftMode
	if len(modes) > 0 {
		copied = make(map[string]config.DriftMode, len(modes))
		for module, mode := range modes {
			copied[module] = mode
		}
	}
	e.mu.Lock()
	e.moduleDriftModes = copied
	e.mu.Unlock()
}

// ForgetConfiguration returns the executor to the state of one that has applied
// no controller config: it stops the module monitors, drops the module DNA of
// the resources it managed, and clears the drift modes and the module installer
// a config sync set. Nothing applied on the host is changed.
func (e *Executor) ForgetConfiguration() {
	e.stopMonitorEngine()
	e.pruneModuleDNAState(nil)
	e.monitorStateMu.Lock()
	clear(e.monitorState)
	e.monitorStateMu.Unlock()
	e.mu.Lock()
	e.driftMode = ""
	e.moduleDriftModes = nil
	e.moduleInstaller = nil
	e.securityFailures = nil
	e.mu.Unlock()
}

// ReplaceModule runs swap, which replaces the installed files of the bundle
// module name, while the executor runs no process of it. See
// factory.ModuleFactory.ReplaceModule.
func (e *Executor) ReplaceModule(ctx context.Context, name string, swap func() error) error {
	return e.factory.ReplaceModule(ctx, name, swap)
}

// TakeOverModuleUse makes the modules that the replaced executor used count as
// used by e, so that one that does not start is reported before its next use.
func (e *Executor) TakeOverModuleUse(replaced *Executor) {
	e.factory.TakeOverUse(replaced.factory)
}

// Close stops the module monitors and every module process of the executor.
// After it the executor starts no monitor and no module process, also for an
// apply that is still running. See factory.ModuleFactory.Close for the wait on
// running module calls.
func (e *Executor) Close(ctx context.Context) {
	e.closed.Store(true)
	e.stopMonitorEngine()
	e.factory.Close(ctx)
}

// ExecuteConfiguration executes the complete configuration for all resources.
func (e *Executor) ExecuteConfiguration(ctx context.Context, cfg config.StewardConfig) ExecutionReport {
	return e.executeConfiguration(ctx, cfg, nil)
}

// executeConfiguration runs every resource. A resource whose module bundle name is
// a key of failedModules is failed with that message without running; its
// siblings are unaffected.
func (e *Executor) executeConfiguration(ctx context.Context, cfg config.StewardConfig, failedModules map[string]string) ExecutionReport {
	report := ExecutionReport{
		StartTime:       time.Now(),
		TotalResources:  len(cfg.Resources),
		ResourceResults: make([]ResourceResult, 0, len(cfg.Resources)),
		Errors:          make([]string, 0),
	}

	e.logger.Info("Starting configuration execution",
		"total_resources", report.TotalResources)

	e.handDeclaredResources(cfg.Resources, failedModules)

	for i, resource := range cfg.Resources {
		select {
		case <-ctx.Done():
			e.logger.Warn("Configuration execution cancelled")
			reason := "execution cancelled: " + ctx.Err().Error()
			report.Errors = append(report.Errors, reason)
			report.failUnreached(cfg.Resources[i:], reason)
			return report
		default:
			var result ResourceResult
			if bundleName, _ := parseModuleRef(resource.Module); failedModules[bundleName] != "" {
				result = ResourceResult{
					ResourceName: resource.Name,
					ModuleName:   resource.Module,
					Status:       StatusFailed,
					Error:        failedModules[bundleName],
				}
			} else {
				result = e.ExecuteResource(ctx, resource)
			}
			report.ResourceResults = append(report.ResourceResults, result)

			switch result.Status {
			case StatusSuccess, StatusNoChange:
				report.SuccessfulCount++
			case StatusFailed, StatusTimeout:
				report.FailedCount++
			case StatusNonCompliant:
				report.NonCompliantCount++
			case StatusDeferred:
				report.DeferredCount++
			case StatusRetryExhausted:
				report.RetryExhaustedCount++
			}
		}
	}

	// Drop DNA snapshot entries for resources no longer in the config so a removed
	// resource disappears from module DNA (#2520). Only the full pass knows the
	// complete managed set, so prune here rather than in ExecuteResource.
	keep := make(map[string]struct{}, len(cfg.Resources))
	for _, r := range cfg.Resources {
		keep[e.GetResourceID(r)] = struct{}{}
	}
	e.pruneModuleDNAState(keep)

	report.EndTime = time.Now()

	e.logger.Info("Configuration execution completed",
		"total", report.TotalResources,
		"successful", report.SuccessfulCount,
		"failed", report.FailedCount,
		"non_compliant", report.NonCompliantCount,
		"deferred", report.DeferredCount,
		"retry_exhausted", report.RetryExhaustedCount,
		"duration", report.EndTime.Sub(report.StartTime))

	return report
}

// failUnreached records each resource that a cancelled run did not reach as
// failed, so that the report names it.
func (r *ExecutionReport) failUnreached(resources []config.ResourceConfig, reason string) {
	for _, resource := range resources {
		r.ResourceResults = append(r.ResourceResults, ResourceResult{
			ResourceName: resource.Name,
			ModuleName:   resource.Module,
			Status:       StatusFailed,
			Error:        "not run: " + reason,
		})
		r.FailedCount++
	}
}

// handDeclaredResources gives every module implementing
// modules.DeclaredResourceAware its complete declared set before resources
// run: the bundles named by resources, plus every module already loaded, which
// receives an empty set once its last resource is removed. Bundles listed in
// failedModules are skipped. A module that fails to load here is left for
// ExecuteResource to report.
func (e *Executor) handDeclaredResources(resources []config.ResourceConfig, failedModules map[string]string) {
	byBundle := make(map[string][]modules.DeclaredResource)
	for _, r := range resources {
		bundle, _ := parseModuleRef(r.Module)
		byBundle[bundle] = append(byBundle[bundle], modules.DeclaredResource{
			Name:       r.Name,
			Module:     r.Module,
			ResourceID: e.getResourceIdentifier(r),
			Config:     r.Config,
		})
	}
	for _, loaded := range e.factory.GetLoadedModules() {
		if _, ok := byBundle[loaded]; !ok {
			byBundle[loaded] = nil
		}
	}
	for bundle, declared := range byBundle {
		if failedModules[bundle] != "" {
			continue
		}
		module, err := e.factory.LoadModule(bundle)
		if err != nil {
			continue
		}
		if aware, ok := module.(modules.DeclaredResourceAware); ok {
			aware.SetDeclared(declared)
		}
	}
}

// ExecuteResource executes configuration for a single resource.
func (e *Executor) ExecuteResource(ctx context.Context, resource config.ResourceConfig) ResourceResult {
	startTime := time.Now()

	result := ResourceResult{
		ResourceName: resource.Name,
		ModuleName:   resource.Module,
		Status:       StatusFailed,
	}

	// For modules that manage filesystem resources (file, directory), use the path
	// from config as the identifier. Otherwise fall back to the resource name.
	// For typed module refs (e.g. "hyperv.vm"), this builds the module-internal
	// typed resourceID (e.g. "vm:m2-test-vm").
	resourceID := e.getResourceIdentifier(resource)

	// A module ref may carry a resource-type suffix (e.g. "hyperv.vm"). The
	// bundle component ("hyperv") selects the signed module bundle to load;
	// the type suffix is resolved into the resourceID by getResourceIdentifier.
	// Loading MUST use the bundle name only — there is one signed bundle per
	// module (ADR-006), and the ".vm"/".vswitch" suffix is a
	// resource-type selector, not a separate module.
	bundle, _ := parseModuleRef(resource.Module)

	// Snapshot drift mode and handler once for this resource's execution.
	// Both may be updated concurrently while the monitor event loop dispatches calls.
	e.mu.RLock()
	driftMode := stewardtypes.EffectiveDriftMode(stewardtypes.StewardSettings{
		DriftMode:        e.driftMode,
		ModuleDriftModes: e.moduleDriftModes,
	}, bundle)
	driftHandler := e.driftHandler
	e.mu.RUnlock()

	// Generate correlation ID for the detection+outcome event pair (ADR-012 §2).
	correlationID := uuid.New().String()
	driftModeStr := "apply"
	if driftMode == config.DriftModeMonitor {
		driftModeStr = "report"
	}

	e.logger.Info("Executing resource configuration",
		"resource", resource.Name,
		"resource_id", resourceID,
		"module", resource.Module)

	module, ok := e.loadResourceModule(&result, resource, bundle)
	if !ok {
		result.ExecutionTime = time.Since(startTime)
		return result
	}

	desiredState, ok := e.prepareDesiredState(&result, resource, module)
	if !ok {
		result.ExecutionTime = time.Since(startTime)
		return result
	}

	// Detection event: enqueued before module.Get so a module hang still leaves
	// the detection observable on the out-of-band channel (ADR-012 §2 crash-isolation).
	e.enqueueDetection(correlationID, resourceID, driftModeStr)

	// module.Get with per-call deadline so a hung module cannot wedge the
	// convergence loop (ADR-012 §7). The deadline is derived from the ambient ctx
	// so outer cancellation still propagates.
	getCallStart := time.Now()
	getCtx, getCancel := context.WithTimeout(ctx, e.moduleCallTimeout)
	defer getCancel()
	// effectiveBudget is the actual enforced duration — min(ctx.Deadline(), e.moduleCallTimeout).
	// Logging this instead of the hardcoded e.moduleCallTimeout ensures the WARN is
	// truthful when a caller supplies a tighter ambient deadline.
	getEffectiveDl, _ := getCtx.Deadline()
	getEffectiveBudget := getEffectiveDl.Sub(getCallStart)
	currentState, err := module.Get(getCtx, resourceID)
	if err != nil {
		result.ExecutionTime = time.Since(startTime)
		if errors.Is(err, context.DeadlineExceeded) {
			result.Status = StatusTimeout
			result.Error = fmt.Sprintf("module.Get did not finish within %s", getEffectiveBudget)
			e.enqueueTimeoutOutcome(correlationID, getEffectiveBudget, result.ExecutionTime)
			e.logger.Warn("module.Get timeout",
				"resource", resource.Name,
				"module", resource.Module,
				"timeout_ms", getEffectiveBudget.Milliseconds(),
				"elapsed_ms", result.ExecutionTime.Milliseconds())
			return result
		}
		result.Error = fmt.Sprintf("failed to get current state: %v", err)
		if rerr := e.handleResourceError(resource, err); rerr != nil {
			result.Error = rerr.Error()
			return result
		}
		return result
	}

	// Capture the observed state for module DNA publication (#2520 mechanism 1).
	// The periodic convergence loop AND monitor-triggered targeted reconciles both
	// land here, so caching the Get result keeps module DNA live at steady state —
	// not only when a change-event fires — with no extra module call.
	// bundle is passed as authority so CollectModuleFragments can emit fragments for
	// steady-state-only resources that have no active monitor (#3333).
	e.cacheModuleDNAState(resourceID, bundle, currentState)

	// Managed-elsewhere short-circuit (Story #2577): a module may report from Get
	// that the resource is real and in its desired terminal state but managed by a
	// DIFFERENT authority — e.g. a clustered HA VM owned by another cluster node.
	// This node is not the manager, so field-level drift against its local view is
	// not meaningful; treat it as compliant with no Compare/Set/Verify. The
	// accountable authority (the CNO for HA VMs) owns "does it exist / have an
	// owner"; a non-owner only abstains.
	if me, ok := currentState.(modules.ManagedElsewhere); ok {
		if managed, authority := me.ManagedElsewhere(); managed {
			result.Status = StatusNoChange
			result.ExecutionTime = time.Since(startTime)
			e.logger.Info("Resource managed on another node — compliant by delegation",
				"resource", resource.Name,
				"managed_by", authority)
			return result
		}
	}

	driftDetected, stateDiff := e.comparator.CompareStates(currentState, desiredState)
	result.DriftDetected = driftDetected
	result.StateDiff = &stateDiff

	if !driftDetected {
		result.Status = StatusNoChange
		result.ExecutionTime = time.Since(startTime)
		e.logger.Info("Resource is already in desired state",
			"resource", resource.Name)
		return result
	}

	e.logger.Info("Configuration drift detected",
		"resource", resource.Name,
		"changes_required", len(stateDiff.ChangedFields),
		"changed_fields", stateDiff.GetChangedFieldNames(),
		"added_fields", stateDiff.GetAddedFieldNames(),
		"removed_fields", stateDiff.GetRemovedFieldNames())

	// Tag the event type for upstream telemetry before invoking the handler.
	// "drift.detected.monitor" lets the controller distinguish monitor-mode stewards
	// from apply-mode stewards that simply have not drifted.
	if driftMode == config.DriftModeMonitor {
		stateDiff.EventType = "drift.detected.monitor"
	} else {
		stateDiff.EventType = "drift.detected"
	}

	// Stamp the module-internal resource identifier so drift-diff accumulation can
	// build the fragment_id for entity-graph EID resolution without re-deriving it.
	stateDiff.ResourceID = resourceID

	// Emit drift event. Handler fires in both modes — ordering is always preserved.
	if driftHandler != nil {
		driftHandler(resource.Name, resource.Module, &stateDiff)
	}

	// In monitor mode, report non-compliance without correcting the drift.
	if driftMode == config.DriftModeMonitor {
		result.Status = StatusNonCompliant
		result.ExecutionTime = time.Since(startTime)
		// Outcome: drift detected and reported; no correction applied.
		e.enqueueOutcome(correlationID, "drift_reported", result.ExecutionTime)
		e.logger.Info("Monitor mode: drift detected, skipping Set",
			"resource", resource.Name,
			"event_type", stateDiff.EventType)
		return result
	}

	// module.Set with per-call deadline (ADR-012 §7).
	setCallStart := time.Now()
	setCtx, setCancel := context.WithTimeout(ctx, e.moduleCallTimeout)
	defer setCancel()
	setEffectiveDl, _ := setCtx.Deadline()
	setEffectiveBudget := setEffectiveDl.Sub(setCallStart)
	reporter, _ := module.(modules.OperationReporter)
	if reporter != nil {
		reporter.TakeOperations() // drop writes left over from an earlier resource
	}
	setErr := module.Set(setCtx, resourceID, desiredState)
	if reporter != nil {
		// Taken even when Set failed: a write that completed before the failure
		// still changed the directory and must be audited.
		result.Operations = reporter.TakeOperations()
	}
	if err := setErr; err != nil {
		result.ExecutionTime = time.Since(startTime)
		if errors.Is(err, context.DeadlineExceeded) {
			result.Status = StatusTimeout
			result.Error = fmt.Sprintf("module.Set did not finish within %s", setEffectiveBudget)
			e.enqueueTimeoutOutcome(correlationID, setEffectiveBudget, result.ExecutionTime)
			e.logger.Warn("module.Set timeout",
				"resource", resource.Name,
				"module", resource.Module,
				"timeout_ms", setEffectiveBudget.Milliseconds(),
				"elapsed_ms", result.ExecutionTime.Milliseconds())
			return result
		}
		// Reboot-deferred: a module's Set returned ErrRebootDeferred because the
		// current time falls outside the resource's reboot_window. This is not a
		// failure — the action is intentionally deferred and will be retried on the
		// next convergence pass once the window opens.
		var rebootErr *modules.RebootDeferredError
		if errors.As(err, &rebootErr) {
			result.Status = StatusDeferred
			result.DeferredUntil = rebootErr.NextWindow
			result.Error = err.Error()
			e.enqueueOutcome(correlationID, "deferred", result.ExecutionTime)
			e.logger.Info("module.Set deferred: reboot outside window",
				"resource", resource.Name,
				"module", resource.Module,
				"deferred_until", result.DeferredUntil)
			return result
		}
		// Retry-exhausted: a module's Set returned RetryExhaustedError because a
		// provably-safe, bounded auto-retry has used up its attempt budget. This is a
		// distinct, queryable terminal state — not a generic convergence failure, and
		// not a state that will keep retrying automatically like StatusDeferred.
		var retryExhaustedErr *modules.RetryExhaustedError
		if errors.As(err, &retryExhaustedErr) {
			result.Status = StatusRetryExhausted
			result.Error = err.Error()
			e.enqueueOutcome(correlationID, "retry-exhausted", result.ExecutionTime)
			e.logger.Warn("module.Set: bounded auto-retry budget exhausted",
				"resource", resource.Name,
				"module", resource.Module,
				"failed_from", logging.SanitizeLogValue(retryExhaustedErr.FailedFrom),
				"last_error", logging.SanitizeLogValue(retryExhaustedErr.LastError))
			return result
		}
		result.Error = fmt.Sprintf("failed to apply configuration: %v", err)
		// Outcome: Set failed; record before error-handling may continue.
		e.enqueueOutcome(correlationID, "error", result.ExecutionTime)
		if rerr := e.handleResourceError(resource, err); rerr != nil {
			result.Error = rerr.Error()
			return result
		}
		return result
	}

	result.ChangesApplied = true

	// verifyChanges with per-call deadline (ADR-012 §7). The deadline applies to
	// the module.Get call inside verifyChanges.
	verifyCallStart := time.Now()
	verifyCtx, verifyCancel := context.WithTimeout(ctx, e.moduleCallTimeout)
	defer verifyCancel()
	verifyEffectiveDl, _ := verifyCtx.Deadline()
	verifyEffectiveBudget := verifyEffectiveDl.Sub(verifyCallStart)
	verifiedState, err := e.verifyChanges(verifyCtx, module, resourceID, desiredState)
	// Set changed the resource, so the pre-Set entry cached above is stale: DNA
	// collected right after this apply must carry the post-Set read, also when
	// drift remains. A failed read leaves the pre-Set entry in place.
	if verifiedState != nil {
		e.cacheModuleDNAState(resourceID, bundle, verifiedState)
	}
	if err != nil {
		result.ExecutionTime = time.Since(startTime)
		e.recordVerifyFailure(&result, resource, correlationID, verifyEffectiveBudget, err)
		return result
	}

	result.Status = StatusSuccess
	result.ExecutionTime = time.Since(startTime)
	// Outcome: convergence applied and verified successfully.
	e.enqueueOutcome(correlationID, "applied", result.ExecutionTime)

	e.logger.Info("Resource configuration applied successfully",
		"resource", resource.Name,
		"duration", result.ExecutionTime)

	return result
}

// loadResourceModule returns the module of a resource. When it does not load, the
// resource stays failed, the reason is recorded in result and false is returned.
// The resource-failure policy applies only when the module-load policy does not
// continue past the failure.
func (e *Executor) loadResourceModule(result *ResourceResult, resource config.ResourceConfig, bundle string) (modules.Module, bool) {
	module, err := e.factory.CreateModuleInstance(bundle)
	if err == nil {
		return module, true
	}
	// The reason can hold text from the installed tree or the module process, and
	// goes to the controller once per resource: keep it on one line and bounded.
	reason := logging.SanitizeLogValue(err.Error())
	if errors.Is(err, factory.ErrModuleLoadSkipped) {
		result.Error = reason
		return nil, false
	}
	result.Error = "failed to load module: " + reason
	if rerr := e.handleResourceError(resource, err); rerr != nil {
		result.Error = logging.SanitizeLogValue(rerr.Error())
	}
	return nil, false
}

// prepareDesiredState builds the desired state of a resource and configures the
// module with it. When either step fails it records the error in result, handled by
// the resource-failure policy, and returns false.
func (e *Executor) prepareDesiredState(result *ResourceResult, resource config.ResourceConfig, module modules.Module) (modules.ConfigState, bool) {
	fail := func(action string, err error) (modules.ConfigState, bool) {
		result.Error = fmt.Sprintf("%s: %v", action, err)
		if rerr := e.handleResourceError(resource, err); rerr != nil {
			result.Error = rerr.Error()
		}
		return nil, false
	}

	desiredState, err := createConfigState(module, resource.Config)
	if err != nil {
		return fail("failed to create config state", err)
	}

	// If the module requires initialization before Get() (e.g., file module needs
	// AllowedBasePath to validate paths before reading), configure it now.
	if configurable, ok := module.(modules.Configurable); ok {
		if err := configurable.Configure(desiredState); err != nil {
			return fail("failed to configure module", err)
		}
	}
	return desiredState, true
}

// createConfigState converts a resource config to the desired state, in the
// module's canonical form when the module defines one.
func createConfigState(module modules.Module, configData map[string]interface{}) (modules.ConfigState, error) {
	if normalizer, ok := module.(modules.DesiredStateNormalizer); ok {
		normalized, err := normalizer.NormalizeDesired(configData)
		if err != nil {
			return nil, err
		}
		configData = normalized
	}
	return NewConfigState(configData), nil
}

// GetResourceID returns the module-internal resource identifier for the given
// ResourceConfig. This is the identifier passed to module.Get, module.Set, and
// Monitor() — callers that need to match ChangeEvent.ResourceID against cfg
// resources must use this method to ensure the IDs are consistent.
func (e *Executor) GetResourceID(resource config.ResourceConfig) string {
	return e.getResourceIdentifier(resource)
}

// parseModuleRef splits a module reference into its bundle and resource-type
// components on the FIRST ".". A ref without a dot has no resource type:
//
//	"hyperv.vm"   -> ("hyperv", "vm")
//	"hyperv.vswitch" -> ("hyperv", "vswitch")
//	"directory"   -> ("directory", "")
//
// The bundle component names the one signed module bundle to load (ADR-006);
// the resource-type component is resolved by the steward executor into the
// module's internal typed resourceID — the bundle is never split.
func parseModuleRef(module string) (bundle, resourceType string) {
	idx := strings.IndexByte(module, '.')
	if idx < 0 {
		return module, ""
	}
	return module[:idx], module[idx+1:]
}

// getResourceIdentifier returns the module-internal identifier passed to the
// module's Get/Set for a resource.
//
// Rules:
//   - Untyped module ref (no "." — e.g. "file", "directory", "script"): keep
//     the legacy behaviour — the "path" config field when set & non-empty,
//     else the plain resource name. This preserves back-compat for the
//     filesystem modules that key on a path.
//   - Typed module ref (e.g. "hyperv.vm", "hyperv.vswitch"): build the module's
//     typed resourceID as "<resourceType>:<name>" (e.g. "vm:m2-test-vm"). The
//     plain resource name stays strictly validated; the type lives in the
//     module field. This is uniform across all typed modules — there is no
//     compound id and no config folding.
func (e *Executor) getResourceIdentifier(resource config.ResourceConfig) string {
	_, resourceType := parseModuleRef(resource.Module)

	if resourceType == "" {
		// Untyped module: legacy path/name behaviour (file, directory, script, …).
		if path, ok := resource.Config["path"].(string); ok && path != "" {
			return path
		}
		return resource.Name
	}

	// Typed resource: "<type>:<name>" (e.g. "vm:m2-test-vm", "vswitch:m2-test-vsw").
	return resourceType + ":" + resource.Name
}

// recordVerifyFailure fills result for a failed post-Set verification: a
// timeout when the verification read exceeded budget, otherwise a failure
// handled by the resource-failure policy. result.ExecutionTime must be set.
func (e *Executor) recordVerifyFailure(result *ResourceResult, resource config.ResourceConfig,
	correlationID string, budget time.Duration, err error) {

	if errors.Is(err, context.DeadlineExceeded) {
		result.Status = StatusTimeout
		result.Error = fmt.Sprintf("verifyChanges did not finish within %s", budget)
		e.enqueueTimeoutOutcome(correlationID, budget, result.ExecutionTime)
		e.logger.Warn("verifyChanges timeout",
			"resource", resource.Name,
			"module", resource.Module,
			"timeout_ms", budget.Milliseconds(),
			"elapsed_ms", result.ExecutionTime.Milliseconds())
		return
	}
	result.Error = fmt.Sprintf("verification failed: %v", err)
	e.enqueueOutcome(correlationID, "error", result.ExecutionTime)
	if rerr := e.handleResourceError(resource, err); rerr != nil {
		result.Error = rerr.Error()
	}
}

// verifyChanges confirms that the applied configuration matches the desired
// state. It returns the state its Get read, also when drift remains, so the
// caller can publish it as module DNA; the state is nil when the Get failed.
func (e *Executor) verifyChanges(ctx context.Context, module modules.Module,
	resourceID string, desiredState modules.ConfigState) (modules.ConfigState, error) {

	currentState, err := module.Get(ctx, resourceID)
	if err != nil {
		return nil, fmt.Errorf("failed to get state for verification: %w", err)
	}

	driftDetected, stateDiff := e.comparator.CompareStates(currentState, desiredState)
	if driftDetected {
		// Promoted from Debug → Info: when a Set passes but verification
		// still finds drift, operators need to know WHAT failed to apply
		// without rebuilding the steward in debug mode. The fields are
		// already structured so they don't clutter normal output.
		e.logger.Info("Verification found remaining drift",
			"changed_fields", stateDiff.GetChangedFieldNames(),
			"added_fields", stateDiff.GetAddedFieldNames(),
			"removed_fields", stateDiff.GetRemovedFieldNames(),
			"detailed_diff", stateDiff.GetDetailedDiff())
		return currentState, fmt.Errorf("verification failed: changes not fully applied, remaining differences: %d changed, %d added, %d removed",
			len(stateDiff.ChangedFields), len(stateDiff.AddedFields), len(stateDiff.RemovedFields))
	}

	return currentState, nil
}

// handleResourceError handles errors according to the configured error handling policy.
// Returns a non-nil error only for ActionFail — the caller must abort the convergence pass.
// For ActionContinue and ActionWarn, returns nil so execution continues.
func (e *Executor) handleResourceError(resource config.ResourceConfig, err error) error {
	switch e.config.ResourceFailure {
	case config.ActionContinue:
		e.logger.Error("Resource execution failed, continuing",
			"resource", logging.SanitizeLogValue(resource.Name),
			"error", logging.SanitizeLogValue(err.Error()))
	case config.ActionWarn:
		e.logger.Warn("Resource execution failed",
			"resource", logging.SanitizeLogValue(resource.Name),
			"error", logging.SanitizeLogValue(err.Error()))
	case config.ActionFail:
		e.logger.Error("Resource execution failed",
			"resource", logging.SanitizeLogValue(resource.Name),
			"error", logging.SanitizeLogValue(err.Error()))
		return fmt.Errorf("convergence aborted by ActionFail policy: %w", err)
	}
	return nil
}

// ApplyConfiguration parses YAML or JSON configuration bytes and applies them
// using the unified execution engine. Returns a ConfigStatusReport suitable for
// publishing to the control plane.
//
// The method accepts both YAML and JSON formats (JSON is valid YAML).
func (e *Executor) ApplyConfiguration(ctx context.Context, configData []byte, version string) (*cpTypes.ConfigStatusReport, error) {
	startTime := time.Now()

	report := &cpTypes.ConfigStatusReport{
		ConfigVersion: version,
		Status:        "OK",
		Message:       "Configuration applied successfully",
		Modules:       make(map[string]cpTypes.ModuleStatus),
		Timestamp:     time.Now(),
	}

	e.logger.Info("Applying configuration", "version", version, "size", len(configData))

	// Parse configuration — YAML v3 accepts both YAML and JSON formats
	var cfg config.StewardConfig
	if err := yaml.Unmarshal(configData, &cfg); err != nil {
		e.logger.Error("Failed to parse configuration", "error", err)
		report.Status = "ERROR"
		report.Message = fmt.Sprintf("Configuration parsing failed: %v", err)
		return report, fmt.Errorf("failed to parse configuration: %w", err)
	}

	// cfg.Steward.ID is the locally-declared steward identifier from the
	// SYNCED config payload — which the controller does not populate (the
	// runtime steward_id comes from registration, not configuration). Logging
	// the empty value pollutes any `tail -1 | grep steward_id` consumer
	// (notably the fleet-e2e framework_test.go:178 wait). Omit when empty.
	logArgs := []interface{}{"resource_count", len(cfg.Resources)}
	if cfg.Steward.ID != "" {
		logArgs = append(logArgs, "steward_id", cfg.Steward.ID)
	}
	e.logger.Info("Parsed configuration", logArgs...)

	// Add tenant context
	if e.tenantID != "" {
		ctx = logging.WithTenant(ctx, e.tenantID)
	}

	failedModules := e.ensureRequiredModules(ctx, cfg.RequiredModules, version)

	execReport := e.executeConfiguration(ctx, cfg, failedModules)

	report.ExecutionTimeMs = execReport.EndTime.Sub(execReport.StartTime).Milliseconds()

	moduleFailed := addFailedModules(report.Modules, failedModules)
	addResourceResults(report, execReport.ResourceResults)
	setReportStatus(report, execReport, moduleFailed)

	report.ExecutionTimeMs = time.Since(startTime).Milliseconds()

	e.logger.Info("Configuration application completed",
		"version", version,
		"status", report.Status,
		"execution_time_ms", report.ExecutionTimeMs)

	return report, nil
}

// applyOutcomeStatus maps a ResourceStatus to the apply-outcome status string used
// in ApplyOutcomeRecord (ADR-022 §6, Issue #3375; "retry_exhausted" added by Issue
// #3803). The classification mirrors the per-module aggregation in addModuleResult.
func applyOutcomeStatus(s ResourceStatus) string {
	switch s {
	case StatusSuccess, StatusNoChange:
		return "applied"
	case StatusNonCompliant, StatusDeferred:
		return "partial"
	case StatusRetryExhausted:
		// Deliberately its own bucket, not "partial": a retry-exhausted resource will
		// NOT be retried again automatically (unlike deferred/non-compliant),
		// and not "failed": it is a known, already-explained gate, not an
		// unclassified convergence bug — this is exactly the distinction Issue #3803
		// exists to make queryable.
		return "retry_exhausted"
	default: // StatusFailed, StatusTimeout, unknown
		return "failed"
	}
}

// ModuleInstaller fetches, verifies and installs one module bundle. It is
// satisfied by *install.Installer.
type ModuleInstaller interface {
	Install(ctx context.Context, publisher, name, version string) (*install.Result, error)
}

const stdlibRequiredMessage = "provided by the installer, not by required_modules"

// moduleInstallTimeout bounds the fetch and install of one required module. The rest of
// the configuration waits for it, so a fetch that stands still must end. It leaves
// time for a large bundle on a slow line.
const moduleInstallTimeout = 15 * time.Minute

func installModule(ctx context.Context, installer ModuleInstaller, publisher, name, version string) error {
	ctx, cancel := context.WithTimeout(ctx, moduleInstallTimeout)
	defer cancel()
	_, err := installer.Install(ctx, publisher, name, version)
	return err
}

// addFailedModules reports each required module that is not usable, also when no resource
// names it: a module can serve something other than a resource, such as live queries. It
// returns whether it added one. A stdlib name is left to the resources that use it: the
// module is there, only the entry in required_modules is of no use.
func addFailedModules(modules map[string]cpTypes.ModuleStatus, failed map[string]string) bool {
	added := false
	for name, message := range failed {
		if slices.Contains(install.StdlibModuleNames(), name) {
			continue
		}
		modules[name] = cpTypes.ModuleStatus{
			Name:      name,
			Status:    "ERROR",
			Message:   message,
			Timestamp: time.Now(),
			Details:   map[string]interface{}{"errors": []string{message}},
		}
		added = true
	}
	return added
}

// ensureRequiredModules pulls every required module that is not installed at its
// exact publisher/name/version. It returns, keyed by module name, the failure
// message for each module that is not usable; resources of those modules fail and
// the rest of the configuration still converges. No installer, or no
// required_modules, is a no-op.
func (e *Executor) ensureRequiredModules(ctx context.Context, required []stewardtypes.RequiredModule, configVersion string) map[string]string {
	e.mu.RLock()
	installer := e.moduleInstaller
	e.mu.RUnlock()
	if installer == nil || len(required) == 0 {
		return nil
	}

	installed, discErr := bundle.DiscoverInstalled(install.DefaultRoot())
	if discErr != nil {
		// A broken sibling tree must not hide the modules that did load.
		e.logger.Warn("Installed module discovery reported errors", "error", logging.SanitizeLogValue(discErr.Error()))
	}

	failed := make(map[string]string)
	for _, rm := range required {
		publisher, name, ok := strings.Cut(rm.Name, "/")
		if !ok || publisher == "" || name == "" {
			// Not a coordinate: no resource can name it as a bundle.
			e.logger.Warn("Ignoring required module without publisher/name form", "module", logging.SanitizeLogValue(rm.Name))
			continue
		}
		failure := e.ensureRequiredModule(ctx, installer, installed[name], publisher, name, rm.Version)
		if failure == "" {
			failure = e.moduleStartFailure(name)
		}
		if failure != "" {
			failed[name] = failure
		}
	}
	return failed
}

// moduleStartFailure returns why the installed version of a module that is in use does not
// start, or "". A module is in use when this executor, the one it replaced or the observe
// loader was asked for it. A module that nothing has used is not started: some bundles
// hold no module process.
func (e *Executor) moduleStartFailure(name string) string {
	err := e.factory.StartUsedModule(name)
	if err == nil && e.observeLoader != nil {
		err = e.observeLoader.StartUsedModule(name)
	}
	if err == nil {
		return ""
	}
	label, reason := logging.SanitizeLogValue(name), logging.SanitizeLogValue(err.Error())
	e.logger.Warn("Required module does not start", "module", label, "error", reason)
	return fmt.Sprintf("required module %s is installed and does not start: %s", label, reason)
}

// ensureRequiredModule pulls one module unless installed, the bundle present under its name
// or nil, is the required one. It returns the failure message, or "" when the module is
// usable. A security failure is not tried again before the next configuration sync.
func (e *Executor) ensureRequiredModule(ctx context.Context, installer ModuleInstaller, installed *bundle.InstalledBundle, publisher, name, version string) string {
	coord := fmt.Sprintf("%s/%s@%s", publisher, name, version)
	label := logging.SanitizeLogValue(coord)

	if slices.Contains(install.StdlibModuleNames(), name) {
		e.logger.Warn("Required module refused", "module", label, "reason", stdlibRequiredMessage)
		return fmt.Sprintf("required module %s: %s", label, stdlibRequiredMessage)
	}
	if isInstalledAs(installed, publisher, version) {
		return ""
	}
	if prior := e.keptSecurityFailure(coord); prior != "" {
		return prior
	}

	if err := installModule(ctx, installer, publisher, name, version); err != nil {
		msg := fmt.Sprintf("required module %s could not be installed: %s", label, logging.SanitizeLogValue(err.Error()))
		if isSecurityRefusal(err) {
			msg = "security failure: " + msg
			e.keepSecurityFailure(coord, msg)
		}
		e.logger.Warn("Required module install failed", "module", label, "error", logging.SanitizeLogValue(err.Error()))
		return msg
	}
	e.logger.Info("Required module installed", "module", label)
	return ""
}

// isInstalledAs reports whether the installed bundle is of this publisher and version.
func isInstalledAs(ib *bundle.InstalledBundle, publisher, version string) bool {
	return ib != nil && ib.Bundle != nil && ib.Bundle.Manifest != nil &&
		ib.Bundle.Manifest.Publisher == publisher && ib.Bundle.Manifest.Version == version
}

// isSecurityRefusal reports whether the installer refused what it fetched for a security
// reason. Any other failure is tried again at the next apply.
func isSecurityRefusal(err error) bool {
	return errors.Is(err, install.ErrTrustRefused) || errors.Is(err, install.ErrBinaryDigestMismatch) ||
		errors.Is(err, install.ErrContentHashMismatch) || errors.Is(err, install.ErrIdentityMismatch)
}

func (e *Executor) keptSecurityFailure(coord string) string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.securityFailures[coord]
}

func (e *Executor) keepSecurityFailure(coord, msg string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.securityFailures == nil {
		e.securityFailures = make(map[string]string)
	}
	e.securityFailures[coord] = msg
}
