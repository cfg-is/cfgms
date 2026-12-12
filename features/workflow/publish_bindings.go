// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package workflow

import (
	"errors"
	"fmt"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

// ScriptBinding binds one (script_id, script_version) a published version's script steps
// reference to script.ScriptApprovalHash of the library version it resolved to in the
// workflow's tenant at publication. It is the operator-payload type, so the binding
// stored on a Publication is exactly the binding the publisher signed.
type ScriptBinding = operatorpayload.WorkflowScriptBinding

// ErrScriptReferenceUnresolved is returned, wrapped, when a script step of a version
// being published names no script id or version, or names one its tenant's library does
// not hold at exactly that version.
var ErrScriptReferenceUnresolved = errors.New("script reference does not resolve")

// ResolveScriptBindings resolves every library script reference of vw's script steps,
// nested ones included (the steps containsScriptStep walks), in tenantID's library and
// returns one binding per distinct (script_id, script_version), hashed with
// script.ScriptApprovalHash under tenantID: the tenant argument the published run path
// hashes with, so publish and run compare like for like. A version without script steps
// returns nil and needs no resolver. A step with an empty script_id or script_version, a
// reference the library cannot read, or one that resolves to another version string (a
// "latest" alias, a non-canonical spelling) fails with ErrScriptReferenceUnresolved.
func ResolveScriptBindings(tenantID string, vw *VersionedWorkflow, resolver script.TenantScriptResolver) ([]ScriptBinding, error) {
	if vw == nil {
		return nil, errors.New("workflow version is nil")
	}
	refs, err := scriptStepReferences(vw.Steps, 0)
	if err != nil || len(refs) == 0 {
		return nil, err
	}
	if resolver == nil {
		return nil, fmt.Errorf("%w: no script library is available", ErrScriptReferenceUnresolved)
	}
	bindings := make([]ScriptBinding, 0, len(refs))
	seen := make(map[[2]string]bool, len(refs))
	for _, ref := range refs {
		key := [2]string{ref.ScriptID, ref.ScriptVersion}
		if seen[key] {
			continue
		}
		seen[key] = true
		b, err := resolveScriptBinding(tenantID, ref, resolver)
		if err != nil {
			return nil, err
		}
		bindings = append(bindings, b)
	}
	return bindings, nil
}

// resolveScriptBinding reads ref's exact version from tenantID's library and hashes it.
func resolveScriptBinding(tenantID string, ref ScriptBinding, resolver script.TenantScriptResolver) (ScriptBinding, error) {
	vs, err := resolver.GetForTenant(tenantID, ref.ScriptID, ref.ScriptVersion)
	if err != nil || vs == nil || vs.Metadata == nil || vs.Metadata.Version == nil ||
		vs.Metadata.ID != ref.ScriptID || vs.Metadata.Version.String() != ref.ScriptVersion {
		return ScriptBinding{}, fmt.Errorf("%w: script %q version %q is not in the workflow tenant's library",
			ErrScriptReferenceUnresolved, ref.ScriptID, ref.ScriptVersion)
	}
	hash := script.ScriptApprovalHash(tenantID, vs)
	if hash == "" {
		return ScriptBinding{}, fmt.Errorf("%w: script %q version %q cannot be hashed",
			ErrScriptReferenceUnresolved, ref.ScriptID, ref.ScriptVersion)
	}
	ref.ApprovalHash = hash
	return ref, nil
}

// scriptStepReferences returns the (script_id, script_version) of every script step in
// steps and in every step that can run as part of them (scriptCarrierSteps), in walk
// order. A script step whose config names no script id or version is an error: it
// cannot be bound. Past maxScriptWalkDepth the walk fails closed, as containsScriptStep
// does.
func scriptStepReferences(steps []Step, depth int) ([]ScriptBinding, error) {
	if len(steps) > 0 && depth > maxScriptWalkDepth {
		return nil, fmt.Errorf("%w: steps are nested too deeply to bind", ErrScriptReferenceUnresolved)
	}
	var refs []ScriptBinding
	for _, step := range steps {
		if step.Type == StepTypeScript {
			id, _ := step.Config["script_id"].(string)
			version, _ := step.Config["script_version"].(string)
			if id == "" || version == "" {
				return nil, fmt.Errorf("%w: script step %q needs a script_id and an explicit script_version",
					ErrScriptReferenceUnresolved, step.Name)
			}
			refs = append(refs, ScriptBinding{ScriptID: id, ScriptVersion: version})
		}
		nested, err := scriptStepReferences(scriptCarrierSteps(step), depth+1)
		if err != nil {
			return nil, err
		}
		refs = append(refs, nested...)
	}
	return refs, nil
}

// FindScriptBinding returns the binding for (scriptID, scriptVersion), if there is one.
func FindScriptBinding(bindings []ScriptBinding, scriptID, scriptVersion string) (ScriptBinding, bool) {
	for _, b := range bindings {
		if b.ScriptID == scriptID && b.ScriptVersion == scriptVersion {
			return b, true
		}
	}
	return ScriptBinding{}, false
}
