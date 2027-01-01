// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package workflow

import (
	"cmp"
	"context"
	"slices"

	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

// StoppedCaller is a published version that a publish of a workflow it calls, at any
// depth, stops until it is published again.
type StoppedCaller struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// EnabledTrigger says an enabled trigger of the tenant pins this version.
	// CallersStoppedByPublish leaves it false; the controller sets it.
	EnabledTrigger bool `json:"enabled_trigger"`
}

// CallersStoppedByPublish is the published versions in tenantID that verify now
// (PublicationStateOf) and no longer would once vw carries a publication that binds
// newBindings: one of their bindings names vw's name and version with another content
// hash or bindings hash (matchesBinding), or they bind such a version at any depth.
// Deprecated versions count: a run or a trigger may still start them. A version that
// already fails is left out. The result is in the order to publish them again
// (inPublishOrder): every listed version of a called name before the listed versions
// that call that name, otherwise by name and version.
//
// It is empty, with nothing read, when vw has no publication or newBindings are the
// bindings it already carries. A check that cannot be made (no store or verifier, a
// store read or a publication check that failed, ctx done) is
// ErrBoundWorkflowsUnavailable, which carries no value read from a stored version.
func CallersStoppedByPublish(ctx context.Context, tenantID string, vw *VersionedWorkflow, newBindings []WorkflowBinding, lookup WorkflowBindingLookup) ([]StoppedCaller, error) {
	breaks, err := bindingsBrokenByPublish(vw, newBindings)
	if err != nil || breaks == nil {
		return nil, err
	}
	if lookup.ConfigStore == nil || lookup.Verify == nil || tenantID == "" {
		return nil, ErrBoundWorkflowsUnavailable
	}
	versions, err := NewWorkflowStore(lookup.ConfigStore, tenantID).ListAllWorkflowVersions(ctx)
	if err != nil {
		return nil, ErrBoundWorkflowsUnavailable
	}
	stopped, err := verifyingNow(ctx, tenantID, callersOfBroken(versions, calledVersionOf(vw), breaks), lookup)
	if err != nil {
		return nil, err
	}
	return inPublishOrder(stopped), nil
}

// verifyingNow is those of callers whose publication verifies now. A check that cannot be
// made is ErrBoundWorkflowsUnavailable.
func verifyingNow(ctx context.Context, tenantID string, callers []*VersionedWorkflow, lookup WorkflowBindingLookup) ([]*VersionedWorkflow, error) {
	var verifying []*VersionedWorkflow
	for _, v := range callers {
		if ctx.Err() != nil {
			return nil, ErrBoundWorkflowsUnavailable
		}
		state := PublicationStateOf(ctx, tenantID, v, lookup)
		if state.Reason == PublicationReasonUnavailable {
			return nil, ErrBoundWorkflowsUnavailable
		}
		if state.Verifies {
			verifying = append(verifying, v)
		}
	}
	return verifying, nil
}

// bindingsBrokenByPublish reports which bindings of vw stop matching once vw binds
// newBindings. It is nil when none can: vw has no publication, or its bindings do not
// change.
func bindingsBrokenByPublish(vw *VersionedWorkflow, newBindings []WorkflowBinding) (func(WorkflowBinding) bool, error) {
	if vw == nil || vw.Publication == nil {
		return nil, nil
	}
	before, err := ownBindingsHash(vw)
	if err != nil {
		return nil, err
	}
	after, err := operatorpayload.WorkflowBindingsHash(newBindings)
	if err != nil || before == after {
		return nil, err
	}
	content, err := CanonicalWorkflowHash(vw)
	if err != nil {
		return nil, err
	}
	target := calledVersionOf(vw)
	return func(b WorkflowBinding) bool {
		return boundVersionOf(b) == target && (b.ContentHash != content || b.BindingsHash != after)
	}, nil
}

func calledVersionOf(vw *VersionedWorkflow) CalledVersion {
	return CalledVersion{Name: vw.Name, Version: vw.SemanticVersion.String()}
}

func boundVersionOf(b WorkflowBinding) CalledVersion {
	return CalledVersion{Name: b.Name, Version: b.Version}
}

// callersOfBroken is the published versions that hold a binding breaks accepts, or bind
// such a version at any depth, target itself left out. It walks the binding graph from
// the broken bindings up and visits each version once, so a cycle ends.
func callersOfBroken(versions []*VersionedWorkflow, target CalledVersion, breaks func(WorkflowBinding) bool) []*VersionedWorkflow {
	boundBy := map[CalledVersion][]*VersionedWorkflow{}
	var queue []*VersionedWorkflow
	for _, v := range versions {
		if v.Publication == nil {
			continue
		}
		for _, b := range v.Publication.WorkflowBindings {
			boundBy[boundVersionOf(b)] = append(boundBy[boundVersionOf(b)], v)
		}
		if slices.ContainsFunc(v.Publication.WorkflowBindings, breaks) {
			queue = append(queue, v)
		}
	}
	seen := map[CalledVersion]bool{target: true}
	var callers []*VersionedWorkflow
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		if key := calledVersionOf(v); !seen[key] {
			seen[key] = true
			callers = append(callers, v)
			queue = append(queue, boundBy[key]...)
		}
	}
	return callers
}

// inPublishOrder lists stopped by name and version, except that every version of a name
// stopped binds comes before the versions that bind it: publishing a caller again binds
// the highest published version of each name it calls, whichever it bound before, so all
// stopped versions of that name must be published first. In a cycle of names the order
// is the one the walk reaches them in.
func inPublishOrder(stopped []*VersionedWorkflow) []StoppedCaller {
	slices.SortFunc(stopped, func(a, b *VersionedWorkflow) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), a.SemanticVersion.Compare(b.SemanticVersion))
	})
	pending := map[string][]*VersionedWorkflow{}
	for _, v := range stopped {
		pending[v.Name] = append(pending[v.Name], v)
	}
	var out []StoppedCaller
	var add func(name string)
	add = func(name string) {
		versions := pending[name]
		delete(pending, name)
		for _, v := range versions {
			for _, b := range v.Publication.WorkflowBindings {
				add(b.Name)
			}
		}
		for _, v := range versions {
			out = append(out, StoppedCaller{Name: name, Version: v.SemanticVersion.String()})
		}
	}
	for _, v := range stopped {
		add(v.Name)
	}
	return out
}
