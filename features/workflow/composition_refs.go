// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// NewStoreWorkflowResolver returns the WorkflowResolver the controller wires
// into the engine (Issue #4638): a workflow referenced by name resolves to the
// latest version stored in the execution tenant's workflow store — the same
// store the workflow API reads and writes for that tenant.
func NewStoreWorkflowResolver(configStore cfgconfig.ConfigStore) WorkflowResolver {
	return func(ctx context.Context, tenantID, name string) (Workflow, error) {
		if tenantID == "" {
			return Workflow{}, fmt.Errorf("workflow '%s' cannot be resolved without a tenant", name)
		}
		vw, err := NewWorkflowStore(configStore, tenantID).GetLatestWorkflow(ctx, name)
		if err != nil {
			return Workflow{}, err
		}
		return vw.Workflow, nil
	}
}

// freeFormKeys are definition fields whose values are author data the engine
// never interprets as a workflow reference (module config, variables, call
// parameters); a key named workflow_path inside them is not a reference.
var freeFormKeys = map[string]bool{"config": true, "variables": true, "parameters": true}

// ContainsFilesystemWorkflowReference reports whether w references a workflow
// by filesystem path (workflow_path) anywhere — nested workflow steps, error
// workflows, composite components, at any depth (Issue #4638). It inspects the
// definition's JSON form, so a step container added later cannot hide a
// reference from it.
func ContainsFilesystemWorkflowReference(w Workflow) (bool, error) {
	tree, err := definitionTree(w)
	if err != nil {
		return false, err
	}
	return walkDefinition(tree, workflowPathIn) != "", nil
}

// ContainsWorkflowReference reports whether w calls another workflow anywhere in its
// definition, by name or by path: a nested workflow step, an error_workflow step, a
// composite component or a workflow-level error workflow, at any depth. A step of one
// of those types counts even when it names nothing. A shared version may not carry one:
// the child would resolve at the owner's latest version, not at a pinned one.
func ContainsWorkflowReference(w Workflow) (bool, error) {
	tree, err := definitionTree(w)
	if err != nil {
		return false, err
	}
	return walkDefinition(tree, workflowReferenceIn) != "", nil
}

// workflowReferenceIn returns a non-empty marker when obj references another workflow:
// a non-empty workflow_name or workflow_path, or a step whose type composes workflows.
func workflowReferenceIn(obj map[string]interface{}) string {
	if s, ok := obj["workflow_name"].(string); ok && s != "" {
		return "workflow_name"
	}
	if found := workflowPathIn(obj); found != "" {
		return found
	}
	switch obj["type"] {
	case string(StepTypeWorkflow), string(StepTypeErrorWorkflow), string(StepTypeComposite):
		return "type"
	}
	return ""
}

// workflowPathIn returns "workflow_path" when obj carries a non-empty
// workflow_path, and "" otherwise.
func workflowPathIn(obj map[string]interface{}) string {
	if s, ok := obj["workflow_path"].(string); ok && s != "" {
		return "workflow_path"
	}
	return ""
}

// definitionTree returns w's JSON form as generic maps and slices, the form
// walkDefinition inspects.
func definitionTree(w Workflow) (interface{}, error) {
	data, err := json.Marshal(w)
	if err != nil {
		return nil, fmt.Errorf("inspect workflow definition: %w", err)
	}
	var tree interface{}
	if err := json.Unmarshal(data, &tree); err != nil {
		return nil, fmt.Errorf("inspect workflow definition: %w", err)
	}
	return tree, nil
}

// walkDefinition calls visit on every object of a definition tree and returns the
// first non-empty result, or "". Objects are visited parent first, keys in sorted
// order and arrays in order, so the result does not depend on map iteration. It
// does not descend into freeFormKeys values: they are author data, not definition
// structure (visit still sees them on the object that holds them).
func walkDefinition(node interface{}, visit func(map[string]interface{}) string) string {
	switch v := node.(type) {
	case map[string]interface{}:
		if found := visit(v); found != "" {
			return found
		}
		keys := make([]string, 0, len(v))
		for key := range v {
			if !freeFormKeys[key] {
				keys = append(keys, key)
			}
		}
		sort.Strings(keys)
		for _, key := range keys {
			if found := walkDefinition(v[key], visit); found != "" {
				return found
			}
		}
	case []interface{}:
		for _, child := range v {
			if found := walkDefinition(child, visit); found != "" {
				return found
			}
		}
	}
	return ""
}
