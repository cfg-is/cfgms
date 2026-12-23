// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package workflow

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/cfgis/cfgms/pkg/operatorpayload"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// WorkflowBinding binds one workflow a published version calls, by name, to the exact
// stored version it resolved to in the workflow's tenant at publication and that
// version's CanonicalWorkflowHash. It is the operator-payload type, so the binding
// stored on a Publication is exactly the binding the publisher signed.
type WorkflowBinding = operatorpayload.WorkflowCallBinding

// ErrWorkflowReferenceUnresolved is returned, wrapped, when a version being published
// calls a workflow that cannot be bound: a call by workflow_path, a call that names no
// workflow, a name in the script-run namespace, a name of which the workflow's tenant
// holds no version that is not deprecated and whose Publication verifies now, more than
// MaxBoundWorkflowCalls distinct calls, or a definition nested too deeply to inspect.
var ErrWorkflowReferenceUnresolved = errors.New("workflow reference does not resolve")

// WorkflowBindingLookup is what ResolveWorkflowBindings reads a called workflow's
// versions with.
type WorkflowBindingLookup struct {
	// ConfigStore holds the tenant's workflow store (NewWorkflowStore): the store the
	// engine's WorkflowResolver (NewStoreWorkflowResolver) reads a called workflow from.
	ConfigStore cfgconfig.ConfigStore
	// Verify verifies a stored version's Publication now, in the tenant that holds it:
	// the controller's Server.VerifyWorkflowPublication, the check a run start makes,
	// set-up revocation included.
	Verify CalledVersionVerifier
}

// ResolveWorkflowBindings binds every workflow vw calls, at any depth of its
// definition (the calls ContainsWorkflowReference sees: workflow steps, error_workflow
// steps, composite components and workflow-level error workflows), in tenantID. Each
// called name is bound once, to the highest semantic version tenantID's workflow store
// holds of it whose Publication verifies now through lookup.Verify, with that version's
// CanonicalWorkflowHash. A deprecated version is never bound. The result is sorted by
// name. A version that calls no workflow returns nil and reads nothing. A call that
// cannot be bound (calledWorkflowNames), more than MaxBoundWorkflowCalls distinct called
// names (refused before any store read) or a name with no version that verifies fails
// with ErrWorkflowReferenceUnresolved; a store read that fails is returned as it is.
func ResolveWorkflowBindings(ctx context.Context, tenantID string, vw *VersionedWorkflow, lookup WorkflowBindingLookup) ([]WorkflowBinding, error) {
	if vw == nil {
		return nil, errors.New("workflow version is nil")
	}
	names, err := calledWorkflowNames(vw.Workflow)
	if err != nil || len(names) == 0 {
		return nil, err
	}
	if len(names) > MaxBoundWorkflowCalls {
		return nil, fmt.Errorf("%w: the version calls %d distinct workflows, more than the %d a publication binds",
			ErrWorkflowReferenceUnresolved, len(names), MaxBoundWorkflowCalls)
	}
	if lookup.ConfigStore == nil || lookup.Verify == nil || tenantID == "" {
		return nil, fmt.Errorf("%w: no workflow store is available", ErrWorkflowReferenceUnresolved)
	}
	store := NewWorkflowStore(lookup.ConfigStore, tenantID)
	bindings := make([]WorkflowBinding, 0, len(names))
	for _, name := range names {
		b, err := resolveWorkflowBinding(ctx, store, name, lookup.Verify)
		if err != nil {
			return nil, err
		}
		bindings = append(bindings, b)
	}
	return bindings, nil
}

// resolveWorkflowBinding binds name to the highest version store holds of it that is not
// deprecated and whose Publication verifies now.
func resolveWorkflowBinding(ctx context.Context, store *WorkflowStore, name string, verify CalledVersionVerifier) (WorkflowBinding, error) {
	versions, err := store.ListWorkflowVersions(ctx, name) // highest semantic version first
	if err != nil {
		return WorkflowBinding{}, fmt.Errorf("read versions of called workflow %q: %w", name, err)
	}
	for _, v := range versions {
		if v == nil || v.Name != name || v.Deprecated || v.Publication == nil || verify(ctx, store.TenantID(), v) != nil {
			continue
		}
		hash, err := CanonicalWorkflowHash(v)
		if err != nil {
			return WorkflowBinding{}, fmt.Errorf("hash called workflow %q: %w", name, err)
		}
		return WorkflowBinding{Name: name, Version: v.SemanticVersion.String(), ContentHash: hash}, nil
	}
	return WorkflowBinding{}, fmt.Errorf("%w: workflow %q has no published version that verifies",
		ErrWorkflowReferenceUnresolved, name)
}

// calledWorkflowNames returns the distinct names w calls (workflowCalls), sorted. A
// call by workflow_path, a call that names no workflow, or a name in the script-run
// namespace fails with ErrWorkflowReferenceUnresolved: none of them can be bound. So
// does a definition too deep to inspect.
func calledWorkflowNames(w Workflow) ([]string, error) {
	calls, err := workflowCalls(w)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrWorkflowReferenceUnresolved, err)
	}
	seen := make(map[string]bool, len(calls))
	var names []string
	for _, c := range calls {
		switch {
		case c.byPath:
			return nil, fmt.Errorf("%w: a workflow called by workflow_path cannot be bound", ErrWorkflowReferenceUnresolved)
		case c.name == "":
			return nil, fmt.Errorf("%w: a workflow call names no workflow", ErrWorkflowReferenceUnresolved)
		case IsScriptRunName(c.name):
			return nil, fmt.Errorf("%w: workflow %q is a script's run workflow and cannot be called",
				ErrWorkflowReferenceUnresolved, c.name)
		case !seen[c.name]:
			seen[c.name] = true
			names = append(names, c.name)
		}
	}
	sort.Strings(names)
	return names, nil
}

// workflowBindingsMatchCalls reports whether bindings name exactly the workflows vw
// calls (calledWorkflowNames), each once. A definition whose calls cannot be bound
// matches nothing.
func workflowBindingsMatchCalls(vw *VersionedWorkflow, bindings []WorkflowBinding) bool {
	names, err := calledWorkflowNames(vw.Workflow)
	if err != nil || len(names) != len(bindings) {
		return false
	}
	bound := make(map[string]bool, len(bindings))
	for _, b := range bindings {
		bound[b.Name] = true
	}
	for _, name := range names {
		if !bound[name] {
			return false
		}
	}
	return len(bound) == len(names)
}
