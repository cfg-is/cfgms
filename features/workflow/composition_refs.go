// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"

	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// NewStoreWorkflowResolver returns the WorkflowResolver the controller wires
// into the engine (Issue #4638): a workflow referenced by name resolves to the
// latest version stored in the execution tenant's workflow store — the same
// store the workflow API reads and writes for that tenant.
func NewStoreWorkflowResolver(configStore cfgconfig.ConfigStore) WorkflowResolver {
	return func(ctx context.Context, tenantID, name string) (*VersionedWorkflow, error) {
		if tenantID == "" {
			return nil, fmt.Errorf("workflow '%s' cannot be resolved without a tenant", name)
		}
		return NewWorkflowStore(configStore, tenantID).GetLatestWorkflow(ctx, name)
	}
}

// NewStoreWorkflowVersionResolver returns the WorkflowVersionResolver the controller
// wires into the engine: exactly version of name in tenantID's workflow store, the
// store NewStoreWorkflowResolver reads.
func NewStoreWorkflowVersionResolver(configStore cfgconfig.ConfigStore) WorkflowVersionResolver {
	return func(ctx context.Context, tenantID, name, version string) (*VersionedWorkflow, error) {
		if tenantID == "" {
			return nil, fmt.Errorf("workflow '%s' cannot be resolved without a tenant", name)
		}
		sv, err := ParseSemanticVersion(version)
		if err != nil {
			return nil, fmt.Errorf("workflow '%s': %w", name, err)
		}
		return NewWorkflowStore(configStore, tenantID).GetWorkflow(ctx, name, *sv)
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
// the child would resolve at the owner's latest version, not at a pinned one. It is the
// same walk (workflowCalls) that collects the names a publication binds
// (calledWorkflowNames), so the two never disagree on what a definition calls.
func ContainsWorkflowReference(w Workflow) (bool, error) {
	calls, err := workflowCalls(w)
	if err != nil {
		return false, err
	}
	return len(calls) > 0, nil
}

// workflowCall is one call of another workflow found in a definition: by name (name
// set), by filesystem path (byPath), or a call that names nothing (neither).
type workflowCall struct {
	name   string
	byPath bool
}

// maxDefinitionWalkDepth bounds the typed walk of a definition (workflowCalls), in
// levels of Go values. Each nesting of a step inside another takes a few levels of Go
// values, so this reaches steps nested far deeper than any realistic definition. No
// other bound limits how deeply a stored definition nests (maxScriptWalkDepth only
// makes the script-step walk treat a deeper tree as holding a script step); a definition
// nested past this bound fails closed (errDefinitionTooDeep).
const maxDefinitionWalkDepth = 1024

// errDefinitionTooDeep is returned when a definition is nested past
// maxDefinitionWalkDepth.
var errDefinitionTooDeep = errors.New("workflow definition is nested too deeply to inspect")

var stepGoType = reflect.TypeOf(Step{})

// workflowCalls returns every call of another workflow in w, at exactly the four places
// a definition names one: in every step the workflow_call of a workflow step, the
// error_workflow of an error_workflow step and each component of a composite step
// (stepCalls), which the engine runs, and the workflow-level error_workflows, which the
// engine stores but never runs: they still count as calls, so they are bound at publish
// and refused where a calling version is. Steps are found by a walk of the
// definition's typed Go value (walkSteps), which reaches a Step through every typed
// field, slice, map and pointer, so a step container added later cannot hide a call; it
// never looks inside interface-typed values (a step's config, variables, parameters,
// an http body, a webhook payload, a transform), which hold author data the engine
// never reads as a step, so a key named workflow_name there is not a call.
func workflowCalls(w Workflow) ([]workflowCall, error) {
	var calls []workflowCall
	for _, ew := range w.ErrorWorkflows {
		calls = append(calls, namedCall(ew.WorkflowName, ew.WorkflowPath)...)
	}
	err := walkSteps(reflect.ValueOf(w), 0, func(step Step) {
		calls = append(calls, stepCalls(step)...)
	})
	if err != nil {
		return nil, err
	}
	return calls, nil
}

// stepCalls returns the calls step makes itself, by its type: the workflow it names in
// workflow_call (workflow), in error_workflow (error_workflow) or in each component
// (composite). A step of one of those types whose config is missing, or a composite
// with no component, makes one call that names nothing. Any other step calls nothing,
// whatever config it carries: the engine does not read it.
func stepCalls(step Step) []workflowCall {
	switch step.Type {
	case StepTypeWorkflow:
		if step.WorkflowCall == nil {
			return []workflowCall{{}}
		}
		return namedCall(step.WorkflowCall.WorkflowName, step.WorkflowCall.WorkflowPath)
	case StepTypeErrorWorkflow:
		if step.ErrorWorkflow == nil {
			return []workflowCall{{}}
		}
		return namedCall(step.ErrorWorkflow.WorkflowName, step.ErrorWorkflow.WorkflowPath)
	case StepTypeComposite:
		if step.Composite == nil || len(step.Composite.Components) == 0 {
			return []workflowCall{{}}
		}
		var calls []workflowCall
		for _, c := range step.Composite.Components {
			calls = append(calls, namedCall(c.WorkflowName, c.WorkflowPath)...)
		}
		return calls
	}
	return nil
}

// namedCall is the call a config with name and path makes: by name, by path (both when
// it sets both), or one that names nothing.
func namedCall(name, path string) []workflowCall {
	var calls []workflowCall
	if name != "" {
		calls = append(calls, workflowCall{name: name})
	}
	if path != "" {
		calls = append(calls, workflowCall{byPath: true})
	}
	if len(calls) == 0 {
		calls = append(calls, workflowCall{})
	}
	return calls
}

// walkSteps calls visit on every Step reachable from v through exported typed fields,
// slices, arrays, map values and pointers, parent first, map entries in key order. It
// does not descend into interface values. Past maxDefinitionWalkDepth it fails.
func walkSteps(v reflect.Value, depth int, visit func(Step)) error {
	if depth > maxDefinitionWalkDepth {
		return errDefinitionTooDeep
	}
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			return nil
		}
		return walkSteps(v.Elem(), depth+1, visit)
	case reflect.Struct:
		return walkStructSteps(v, depth, visit)
	case reflect.Slice, reflect.Array:
		return walkEachStep(v.Len(), v.Index, depth, visit)
	case reflect.Map:
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return fmt.Sprint(keys[i].Interface()) < fmt.Sprint(keys[j].Interface()) })
		return walkEachStep(len(keys), func(i int) reflect.Value { return v.MapIndex(keys[i]) }, depth, visit)
	}
	return nil
}

// walkStructSteps visits v when it is a Step, then walks its exported fields.
func walkStructSteps(v reflect.Value, depth int, visit func(Step)) error {
	if v.Type() == stepGoType {
		visit(v.Interface().(Step))
	}
	t := v.Type()
	return walkEachStep(v.NumField(), func(i int) reflect.Value {
		if !t.Field(i).IsExported() {
			return reflect.Value{}
		}
		return v.Field(i)
	}, depth, visit)
}

// walkEachStep walks the n values at(0) .. at(n-1), one level below depth.
func walkEachStep(n int, at func(int) reflect.Value, depth int, visit func(Step)) error {
	for i := 0; i < n; i++ {
		if err := walkSteps(at(i), depth+1, visit); err != nil {
			return err
		}
	}
	return nil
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
