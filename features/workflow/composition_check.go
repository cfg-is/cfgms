// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"errors"
	"fmt"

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
// origin is a trigger or a grant: such a run runs only the version it was started
// with, and a called workflow would resolve at the latest version of its name.
var ErrCalledWorkflowNotPinned = errors.New("a run started by a trigger, an automation grant or a share, or through the relay by a run of a trigger or a grant, runs only the version it was started with and calls no other workflow")

// ErrCalledWorkflowNotVerified refuses a called version whose Publication does not
// verify now: a direct start of it would be refused too.
var ErrCalledWorkflowNotVerified = errors.New("the called workflow version's publication does not verify")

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
func NewComposedWorkflowCheck(verify CalledVersionVerifier) ComposedWorkflowCheck {
	return func(ctx context.Context, execution *WorkflowExecution, ownerTenant string, called *VersionedWorkflow) error {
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
