// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"errors"
	"fmt"

	"github.com/cfgis/cfgms/pkg/operatorpayload"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// ComposedWorkflowCheck decides whether a running execution may run the version of a
// workflow it calls (a workflow step, an error_workflow step or a composite component),
// as the WorkflowResolver returned it from ownerTenant's library. The engine asks it in
// loadWorkflowByName, after the resolver and before anything of the called workflow
// runs; an error fails the call.
type ComposedWorkflowCheck func(ctx context.Context, execution *WorkflowExecution, ownerTenant string, called *VersionedWorkflow) error

// ErrCalledWorkflowNotPinned refuses a call from a run started by a trigger, an
// automation grant or a share, or started through the steward relay by a run whose
// origin is a trigger or a grant, when the version it runs has no verified Publication
// that binds the workflows it calls: such a run runs only versions a pin, a share or an
// approval covers, and an unbound call would resolve at the latest version of its name.
var ErrCalledWorkflowNotPinned = errors.New("a run started by a trigger, an automation grant or a share, or through the relay by a run of a trigger or a grant, calls another workflow only at the version its publication binds; publish the calling version again to bind the workflows it calls")

// ErrCalledWorkflowNotBound refuses a call, from a run whose verified Publication binds
// the workflows it calls, of a name that Publication binds no version of.
var ErrCalledWorkflowNotBound = errors.New("the calling version's publication binds no version of the called workflow")

// ErrCalledWorkflowNotVerified refuses a called version whose Publication does not
// verify now: a direct start of it would be refused too.
var ErrCalledWorkflowNotVerified = errors.New("the called workflow version's publication does not verify")

// ErrCallingVersionNotVerified refuses the start of a published version that calls other
// workflows when its own Publication does not verify at the engine's admission (its
// signer's set-up revoked after the start check, the verifier failing or not wired, or
// the definition not the stored one): its calls run only at the versions a verified
// Publication binds, never at the latest version of their names.
var ErrCallingVersionNotVerified = errors.New("the version's publication does not verify now, so the workflows it calls cannot run at the versions it binds")

// msgCalledVersionRefused is the one sentence a refused call of a workflow at the
// version its caller's Publication binds carries in the run, its steps and its error
// details. A run tenant reads them (a client reads its run of a shared version), so the
// called workflow, its bound version and the reason are logged on the controller only.
const msgCalledVersionRefused = "a called workflow did not pass its version check"

// calledVersionRefusal is a refused bound call: its text is msgCalledVersionRefused and
// its cause (an ErrCalledWorkflowNotBound or ErrCalledWorkflowNotVerified naming the
// workflow and version) stays reachable through errors.Is and errors.As only.
type calledVersionRefusal struct{ cause error }

func (r *calledVersionRefusal) Error() string { return msgCalledVersionRefused }
func (r *calledVersionRefusal) Unwrap() error { return r.cause }

// isCalledVersionRefusal reports whether err is a refused bound call.
func isCalledVersionRefusal(err error) bool {
	var r *calledVersionRefusal
	return errors.As(err, &r)
}

// ErrCalledWorkflowAuthorityUnknown refuses a call from a run with no run record, whose
// record names an authority the check does not know, or that was started through the
// relay and whose record names no known origin.
var ErrCalledWorkflowAuthorityUnknown = errors.New("the calling run's authority is not known")

// CalledVersionVerifier verifies the Publication of vw, held by tenantID, now (the
// controller's Server.VerifyWorkflowPublication, which includes the set-up revocation
// record).
type CalledVersionVerifier func(ctx context.Context, tenantID string, vw *VersionedWorkflow) error

// NewComposedWorkflowCheck returns the ComposedWorkflowCheck the controller installs: a
// called workflow passes the same version checks as the workflow that calls it. It
// checks, in this order:
//
//  1. A grant binding on the run (execution.Restricted) or inherited in ctx refuses
//     the call with ErrCalledWorkflowNotPinned.
//  2. A run with no execution or no run record refuses it with
//     ErrCalledWorkflowAuthorityUnknown. The one start that names no record, the
//     registration approval hook, runs without an authenticated tenant, in which no
//     called workflow resolves either.
//  3. A record of owner or grant authority, or of a shared version, refuses it with
//     ErrCalledWorkflowNotPinned.
//  4. A run started through the steward relay (StartedBy.Kind RunInitiatorRelay) is
//     decided on its record's Origin, the origin of the run that asked
//     (relayRecordMayCompose): no Origin, or one that is not Known, refuses it with
//     ErrCalledWorkflowAuthorityUnknown; a trigger or a grant origin refuses it with
//     ErrCalledWorkflowNotPinned (the start check refuses such a version before it
//     starts; this is the second line); a person's or an API key's origin goes on to
//     step 5. The Origin is stored beside the record and restored with it when a run
//     resumes from an approval checkpoint.
//  5. A record whose authority is not caller refuses it with
//     ErrCalledWorkflowAuthorityUnknown.
//  6. Otherwise (a person's or an API key's own run, caller authority) the called
//     version runs as a direct start of it would: a version that carries a
//     Publication must verify now in ownerTenant through verify, else
//     ErrCalledWorkflowNotVerified; a version with no Publication runs. With no
//     verify, a called version that carries a Publication is refused.
//
// A run whose verified Publication binds the workflows it calls (callsBound: a run of a
// published version, whatever started it, grant-bound runs included) skips steps 1 to 6:
// the called version must be exactly the one the binding names (matchesBinding: name,
// version, canonical content hash and the hash of its own workflow bindings) and carry
// a Publication that verifies now in ownerTenant (boundCallMayRun). A grant-bound caller
// was approved for automation at its start; the versions it binds need no approval of
// their own.
func NewComposedWorkflowCheck(verify CalledVersionVerifier) ComposedWorkflowCheck {
	return func(ctx context.Context, execution *WorkflowExecution, ownerTenant string, called *VersionedWorkflow) error {
		if execution != nil && execution.callsBound {
			return boundCallMayRun(ctx, execution, ownerTenant, called, verify)
		}
		if err := callingRunMayCompose(ctx, execution); err != nil {
			return err
		}
		if called == nil || called.Publication == nil {
			return nil
		}
		if verify == nil || verify(ctx, ownerTenant, called) != nil {
			return fmt.Errorf("workflow '%s': %w", called.Name, ErrCalledWorkflowNotVerified)
		}
		return nil
	}
}

// boundCallMayRun is the check of a call from a run whose verified Publication binds
// its calls: called is the version execution's binding names for its name, and its own
// Publication verifies now in ownerTenant.
func boundCallMayRun(ctx context.Context, execution *WorkflowExecution, ownerTenant string, called *VersionedWorkflow, verify CalledVersionVerifier) error {
	if called == nil {
		return ErrCalledWorkflowNotBound
	}
	binding, ok := execution.boundCall(called.Name)
	if !ok {
		return fmt.Errorf("workflow '%s': %w", called.Name, ErrCalledWorkflowNotBound)
	}
	if err := matchesBinding(called, binding); err != nil {
		return err
	}
	if called.Publication == nil || verify == nil || verify(ctx, ownerTenant, called) != nil {
		return fmt.Errorf("workflow '%s': %w", called.Name, ErrCalledWorkflowNotVerified)
	}
	return nil
}

// boundCall returns the binding execution's verified Publication holds for name.
func (we *WorkflowExecution) boundCall(name string) (WorkflowBinding, bool) {
	for _, b := range we.boundCalls {
		if b.Name == name {
			return b, true
		}
	}
	return WorkflowBinding{}, false
}

// matchesBinding requires vw to be exactly the version binding names: the same name and
// semantic version, the canonical content hash the binding signed, and own workflow
// bindings (its Publication's) whose WorkflowBindingsHash is the bindings hash the
// binding signed, "" when vw binds no workflow. A caller's publication so fixes the
// version of every workflow at every depth: a called version whose publication binds
// other versions than when the caller was published does not match until the caller is
// published again. The start check (VerifyBoundWorkflows) and the engine's bound call
// (resolveBoundCall, boundCallMayRun) both match here. Anything else wraps
// ErrCalledWorkflowNotVerified.
func matchesBinding(vw *VersionedWorkflow, binding WorkflowBinding) error {
	if vw == nil || vw.Name != binding.Name || vw.SemanticVersion.String() != binding.Version {
		return fmt.Errorf("workflow '%s' is not the version %s its caller's publication binds: %w",
			binding.Name, binding.Version, ErrCalledWorkflowNotVerified)
	}
	hash, err := CanonicalWorkflowHash(vw)
	if err != nil || hash != binding.ContentHash {
		return fmt.Errorf("workflow '%s' version %s is not the content its caller's publication binds: %w",
			binding.Name, binding.Version, ErrCalledWorkflowNotVerified)
	}
	if own, err := ownBindingsHash(vw); err != nil || own != binding.BindingsHash {
		return fmt.Errorf("workflow '%s' version %s does not call the versions its caller's publication binds: %w",
			binding.Name, binding.Version, ErrCalledWorkflowNotVerified)
	}
	return nil
}

// errUnpublishedCallingVersion is returned when the own bindings of a version with no
// Publication whose definition calls other workflows are asked for: it binds nothing, so
// no binding of it matches, an empty bindings hash included.
var errUnpublishedCallingVersion = errors.New("an unpublished version that calls other workflows binds none of them")

// ownBindingsHash is the WorkflowBindingsHash of vw's own workflow bindings (its
// Publication's): what a binding of vw signs as its bindings hash. A version with no
// Publication has "" only when its definition calls no workflow; one that calls any (or
// cannot be inspected) fails with errUnpublishedCallingVersion, never "".
func ownBindingsHash(vw *VersionedWorkflow) (string, error) {
	if vw.Publication != nil {
		return operatorpayload.WorkflowBindingsHash(vw.Publication.WorkflowBindings)
	}
	if callsWorkflows(vw.Workflow) {
		return "", errUnpublishedCallingVersion
	}
	return "", nil
}

// callingRunMayCompose is nil when execution's authority lets it call another workflow
// (steps 1 to 5 of NewComposedWorkflowCheck): a person's or an API key's own run.
func callingRunMayCompose(ctx context.Context, execution *WorkflowExecution) error {
	if inheritedGrantBinding(ctx) != nil || execution != nil && execution.Restricted != nil {
		return ErrCalledWorkflowNotPinned
	}
	if execution == nil || execution.Record == nil {
		return ErrCalledWorkflowAuthorityUnknown
	}
	return recordMayCompose(execution.Record)
}

// recordMayCompose is steps 3 to 5 of NewComposedWorkflowCheck for rec.
func recordMayCompose(rec *RunRecord) error {
	switch {
	case rec.Authority == RunAuthorityOwner || rec.Authority == RunAuthorityGrant || rec.Shared:
		return ErrCalledWorkflowNotPinned
	case rec.StartedBy.Kind == RunInitiatorRelay:
		return relayRecordMayCompose(rec)
	case rec.Authority == RunAuthorityCaller:
		return nil
	}
	return ErrCalledWorkflowAuthorityUnknown
}

// relayRecordMayCompose is step 4 of NewComposedWorkflowCheck: rec is a run started
// through the steward relay, decided on the origin of the run that asked.
func relayRecordMayCompose(rec *RunRecord) error {
	origin, named := rec.RunOrigin()
	switch {
	case !named || !origin.Known():
		return ErrCalledWorkflowAuthorityUnknown
	case origin.Kind == business.RunOriginTrigger || origin.Kind == business.RunOriginGrant:
		return ErrCalledWorkflowNotPinned
	case rec.Authority == RunAuthorityCaller:
		return nil
	}
	return ErrCalledWorkflowAuthorityUnknown
}
