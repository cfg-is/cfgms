// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package execution

import (
	"github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/factory"
	stewardtesting "github.com/cfgis/cfgms/features/steward/testing"
)

// ExecutorFactory exposes the factory field of Executor for package execution_test inspection.
var ExecutorFactory = func(e *Executor) *factory.ModuleFactory { return e.factory }

// ExecutorComparator exposes the comparator field of Executor for package execution_test inspection.
var ExecutorComparator = func(e *Executor) *stewardtesting.StateComparator { return e.comparator }

// HandleResourceError exposes the unexported handleResourceError method for package execution_test files.
var HandleResourceError = (*Executor).handleResourceError

// ExecutorDriftMode exposes the driftMode field of Executor for package execution_test inspection.
var ExecutorDriftMode = func(e *Executor) config.DriftMode { return e.driftMode }

// MaxModuleFragments exposes the CollectModuleFragments count bound so package
// execution_test asserts against the real constant rather than a copy of it.
const MaxModuleFragments = maxModuleFragments

// MaxModuleFragmentCanonicalBytes exposes the CollectModuleFragments per-fragment
// size bound for package execution_test.
const MaxModuleFragmentCanonicalBytes = maxModuleFragmentCanonicalBytes

// IsReconcileFailureForTest exposes isReconcileFailure (Issue #3876) so package
// execution_test can assert its classification directly, independently of
// driving each ResourceStatus through a full targeted-reconcile dispatch.
var IsReconcileFailureForTest = isReconcileFailure

// ExecutorModuleDriftModes exposes the moduleDriftModes field of Executor for
// package execution_test inspection.
var ExecutorModuleDriftModes = func(e *Executor) map[string]config.DriftMode {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.moduleDriftModes
}

// ExecutorModuleInstaller exposes the moduleInstaller field of Executor for
// package execution_test inspection.
var ExecutorModuleInstaller = func(e *Executor) ModuleInstaller {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.moduleInstaller
}
