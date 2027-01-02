// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package workflow

import (
	"context"
	"errors"
	"fmt"
	"slices"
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
// CanonicalWorkflowHash and the WorkflowBindingsHash of that version's own workflow
// bindings (empty when it calls no workflow). A deprecated version is never bound. The result is sorted by
// name. A version that calls no workflow returns nil and reads nothing. A call that
// cannot be bound (calledWorkflowNames), more than MaxBoundWorkflowCalls distinct called
// names (refused before any store read) or a name with no version that verifies fails
// with ErrWorkflowReferenceUnresolved; a store read that fails is returned as it is. When
// it could not be checked whether a version higher than every one that verifies does, it
// fails with an *UncheckedVersionError: an older version is not bound in its place.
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
// deprecated and whose Publication verifies now. When the Publication of a higher one could
// not be checked (ErrPublicationCheckUnavailable) that is not known, and it fails rather
// than bind an older version.
func resolveWorkflowBinding(ctx context.Context, store *WorkflowStore, name string, verify CalledVersionVerifier) (WorkflowBinding, error) {
	versions, err := store.ListWorkflowVersions(ctx, name) // highest semantic version first
	if err != nil {
		return WorkflowBinding{}, fmt.Errorf("read versions of called workflow %q: %w", name, err)
	}
	for _, v := range versions {
		if v == nil || v.Name != name || v.Deprecated || v.Publication == nil {
			continue
		}
		verifies, err := publicationVerifies(ctx, store.TenantID(), v, verify)
		if err != nil {
			return WorkflowBinding{}, err
		}
		if !verifies {
			continue
		}
		return bindingTo(name, v)
	}
	return WorkflowBinding{}, fmt.Errorf("%w: workflow %q has no published version that verifies",
		ErrWorkflowReferenceUnresolved, name)
}

// UncheckedVersionError is a called workflow's version whose Publication could not be
// checked, so that the version to bind is not known. It wraps the cause, an
// ErrPublicationCheckUnavailable.
type UncheckedVersionError struct {
	Name, Version string
	err           error
}

func (e *UncheckedVersionError) Error() string {
	return fmt.Sprintf("check called workflow %q version %s: %v", e.Name, e.Version, e.err)
}
func (e *UncheckedVersionError) Unwrap() error { return e.err }

// publicationVerifies reports whether v's Publication verifies now in tenantID; an
// *UncheckedVersionError means that it could not be checked.
func publicationVerifies(ctx context.Context, tenantID string, v *VersionedWorkflow, verify CalledVersionVerifier) (bool, error) {
	err := verify(ctx, tenantID, v)
	if errors.Is(err, ErrPublicationCheckUnavailable) {
		return false, &UncheckedVersionError{Name: v.Name, Version: v.SemanticVersion.String(), err: err}
	}
	return err == nil, nil
}

// bindingTo is the binding of v, a version of name.
func bindingTo(name string, v *VersionedWorkflow) (WorkflowBinding, error) {
	hash, err := CanonicalWorkflowHash(v)
	if err != nil {
		return WorkflowBinding{}, fmt.Errorf("hash called workflow %q: %w", name, err)
	}
	own, err := ownBindingsHash(v)
	if err != nil {
		return WorkflowBinding{}, fmt.Errorf("hash the workflow bindings of called workflow %q: %w", name, err)
	}
	return WorkflowBinding{Name: name, Version: v.SemanticVersion.String(), ContentHash: hash, BindingsHash: own}, nil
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

// ErrBoundWorkflowNotVerified is returned, wrapped, when a workflow a published version
// calls is not the version its Publication binds or no longer verifies
// (VerifyBoundWorkflows).
var ErrBoundWorkflowNotVerified = errors.New("a workflow the version calls is not a published version that verifies at the version its publication binds")

// ErrBoundWorkflowsUnavailable is returned, wrapped, when VerifyBoundWorkflows cannot
// make its check: no workflow store or verifier, a store read that failed for a reason
// other than an absent version, or a bound version that matches its binding and whose own
// Publication could not be checked (ErrPublicationCheckUnavailable).
var ErrBoundWorkflowsUnavailable = errors.New("the workflows the version calls could not be read")

// VerifyBoundWorkflows checks every workflow vw's Publication binds, at every depth, in
// tenantID, the tenant that holds vw and in which its calls resolve: the exact bound
// version is stored in tenantID's workflow store (lookup.ConfigStore), its canonical
// content hash is the bound hash and the hash of its own workflow bindings is the bound
// bindings hash (matchesBinding), its own Publication verifies now
// through lookup.Verify (set-up revocation included; VerifyPublication also requires its
// bindings to name exactly the workflows it calls), and its own bindings pass the same
// way. It walks at most maxWorkflowNestingDepth workflows deep counting vw, as the
// engine runs them, and at most maxComposedWorkflowsPerExecution bound versions in all;
// a name that is already on the path (a cycle) fails. Every failure is a
// *BoundWorkflowError, which wraps ErrBoundWorkflowNotVerified and names the binding at
// fault, the path to it and the reason (a PublicationReason*), except a check that could
// not be made (no store or verifier, a store read that failed other than for an absent
// version), which wraps ErrBoundWorkflowsUnavailable; a *BoundWorkflowError for a bound
// version that matches its binding and whose Publication could not be checked wraps both. A
// version with no Publication, or
// whose Publication binds nothing, passes: it is not asked to bind anything here. The
// caller verifies vw's own Publication.
func VerifyBoundWorkflows(ctx context.Context, tenantID string, vw *VersionedWorkflow, lookup WorkflowBindingLookup) error {
	if vw == nil || vw.Publication == nil || len(vw.Publication.WorkflowBindings) == 0 {
		return nil
	}
	if lookup.ConfigStore == nil || lookup.Verify == nil || tenantID == "" {
		return fmt.Errorf("%w: no workflow store is available", ErrBoundWorkflowsUnavailable)
	}
	walk := &boundWalk{store: NewWorkflowStore(lookup.ConfigStore, tenantID), verify: lookup.Verify}
	return walk.check(ctx, vw, []string{vw.Name}, nil)
}

// BoundWorkflowError is a VerifyBoundWorkflows failure: Binding is the binding at fault,
// held by the calling version itself when Path is empty, else by the version the last
// binding of Path names; Path is the bindings from the calling version down to that
// holder, outermost first. Reason is the PublicationReason* that says why. Its text is
// the wrapped detail, which wraps ErrBoundWorkflowNotVerified and, when only the Publication
// of the bound version could not be checked, ErrBoundWorkflowsUnavailable.
type BoundWorkflowError struct {
	Reason  string
	Binding WorkflowBinding
	Path    []WorkflowBinding
	err     error
}

func (e *BoundWorkflowError) Error() string { return e.err.Error() }
func (e *BoundWorkflowError) Unwrap() error { return e.err }

// boundWalk is one VerifyBoundWorkflows walk: the store the bound versions are read
// from, the verifier, and the count of bound versions checked so far.
type boundWalk struct {
	store   *WorkflowStore
	verify  CalledVersionVerifier
	visited int
}

// fault is the *BoundWorkflowError of binding b, held at the end of path, for reason,
// whose text is format and args wrapping ErrBoundWorkflowNotVerified.
func fault(reason string, b WorkflowBinding, path []WorkflowBinding, format string, args ...any) error {
	return &BoundWorkflowError{Reason: reason, Binding: b, Path: slices.Clone(path),
		err: fmt.Errorf("%w: "+format, append([]any{ErrBoundWorkflowNotVerified}, args...)...)}
}

// check checks each binding of vw's Publication; chain is the path of names from the
// outermost version to vw, and path the bindings that lead to vw.
func (w *boundWalk) check(ctx context.Context, vw *VersionedWorkflow, chain []string, path []WorkflowBinding) error {
	for _, b := range vw.Publication.WorkflowBindings {
		switch {
		case slices.Contains(chain, b.Name):
			return fault(PublicationReasonCallsOverLimit, b, path, "workflow %q calls itself through %v", b.Name, chain)
		case len(chain) >= maxWorkflowNestingDepth:
			return fault(PublicationReasonCallsOverLimit, b, path, "workflow %q would nest deeper than %d workflows", b.Name, maxWorkflowNestingDepth)
		}
		w.visited++
		if w.visited > maxComposedWorkflowsPerExecution {
			return fault(PublicationReasonCallsOverLimit, b, path, "more than %d bound workflows", maxComposedWorkflowsPerExecution)
		}
		callee, err := w.load(ctx, b, path)
		if err != nil {
			return err
		}
		if err := w.check(ctx, callee, append(slices.Clone(chain), b.Name), append(slices.Clone(path), b)); err != nil {
			return err
		}
	}
	return nil
}

// load reads exactly the version b binds and requires it to be the bound content with a
// Publication that verifies now. A bound version that is the bound content but whose own
// bindings differ from the ones bound is called_bindings_hash_missing when b carries no
// bindings hash and called_bindings_changed otherwise, unless that version's own
// Publication does not verify, which is called_not_verified: it must be published first.
func (w *boundWalk) load(ctx context.Context, b WorkflowBinding, path []WorkflowBinding) (*VersionedWorkflow, error) {
	sv, err := ParseSemanticVersion(b.Version)
	if err != nil {
		return nil, fault(PublicationReasonCalledNotVerified, b, path, "workflow %q has no version %q", b.Name, b.Version)
	}
	callee, err := w.store.GetWorkflow(ctx, b.Name, *sv)
	if err != nil && !errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return nil, fmt.Errorf("%w: workflow %q version %s: %v", ErrBoundWorkflowsUnavailable, b.Name, b.Version, err)
	}
	if err != nil || callee == nil {
		return nil, fault(PublicationReasonCalledNotVerified, b, path, "workflow %q version %s is not stored", b.Name, b.Version)
	}
	check := publicationCheckOf(ctx, w, callee)
	if err := matchesBinding(callee, b); err != nil {
		return nil, fault(bindingMismatchReason(callee, b, check), b, path, "%v", err)
	}
	switch check {
	case calleeUnchecked:
		return nil, fault(PublicationReasonUnavailable, b, path,
			"%w: the publication of workflow %q version %s could not be checked", ErrBoundWorkflowsUnavailable, b.Name, b.Version)
	case calleeNotVerified:
		return nil, fault(PublicationReasonCalledNotVerified, b, path,
			"workflow %q version %s is not published or its publication does not verify", b.Name, b.Version)
	}
	return callee, nil
}

// Outcomes of checking a bound version's own Publication.
const (
	calleeVerified = iota
	calleeNotVerified
	// calleeUnchecked: the check could not be made (ErrPublicationCheckUnavailable).
	// The walk still fails, as for a Publication that does not verify, with the reason
	// unavailable.
	calleeUnchecked
)

// publicationCheckOf checks callee's own Publication through w.verify.
func publicationCheckOf(ctx context.Context, w *boundWalk, callee *VersionedWorkflow) int {
	if callee.Publication == nil {
		return calleeNotVerified
	}
	err := w.verify(ctx, w.store.TenantID(), callee)
	switch {
	case err == nil:
		return calleeVerified
	case errors.Is(err, ErrPublicationCheckUnavailable):
		return calleeUnchecked
	}
	return calleeNotVerified
}

// bindingMismatchReason is the reason a stored callee does not match b
// (matchesBinding failed): called_not_verified when it is not the bound content;
// unavailable when its own Publication could not be checked; called_not_verified when
// that Publication does not verify; else its own bindings differ from the ones bound,
// called_bindings_hash_missing when b carries no bindings hash and
// called_bindings_changed when it does.
func bindingMismatchReason(callee *VersionedWorkflow, b WorkflowBinding, check int) string {
	hash, err := CanonicalWorkflowHash(callee)
	switch {
	case err != nil || hash != b.ContentHash:
		return PublicationReasonCalledNotVerified
	case check == calleeUnchecked:
		return PublicationReasonUnavailable
	case check != calleeVerified:
		return PublicationReasonCalledNotVerified
	case b.BindingsHash == "":
		return PublicationReasonCalledBindingsHashMissing
	}
	return PublicationReasonCalledBindingsChanged
}
