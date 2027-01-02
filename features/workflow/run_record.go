// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"errors"
	"time"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// RunInitiatorKind names what started an execution.
type RunInitiatorKind string

const (
	// RunInitiatorUser is a person: a web, CLI or certificate session.
	RunInitiatorUser RunInitiatorKind = "user"
	// RunInitiatorAPIKey is an API key.
	RunInitiatorAPIKey RunInitiatorKind = "api_key"
	// RunInitiatorAutomationGrant is an automation grant (ADR-036 section 3).
	RunInitiatorAutomationGrant RunInitiatorKind = "automation_grant"
	// RunInitiatorTrigger is a schedule or trigger; its ID is the trigger ID.
	RunInitiatorTrigger RunInitiatorKind = "trigger"
	// RunInitiatorRelay is a script run's call through the steward relay; its ID is the
	// relay principal (relay:<steward>:<execution>). The run acts with the script run's
	// content permissions, never as a person.
	RunInitiatorRelay RunInitiatorKind = "relay"
)

// RunAuthority names who authorized the start of an execution. What the run may do comes
// from the permission list of the version it runs.
type RunAuthority string

const (
	// RunAuthorityCaller is the permissions of the person or key that started it.
	RunAuthorityCaller RunAuthority = "caller"
	// RunAuthorityGrant is the automation grant that started it.
	RunAuthorityGrant RunAuthority = "grant"
	// RunAuthorityOwner is the authority of a schedule or trigger's owner, checked at
	// each fire (trigger.FireAuthorizer).
	RunAuthorityOwner RunAuthority = "owner"
)

// RunInitiator is who started an execution: the kind and its ID (account, API key or
// automation grant ID).
type RunInitiator struct {
	Kind RunInitiatorKind `json:"kind"`
	ID   string           `json:"id"`
}

// RunRecord is the durable record of an execution's start: who started it, on what
// authority, the semantic version that ran, and the tenant that owns that version when
// it is not the tenant the execution runs in. The engine sets it from the start call
// (WithRunRecord), never from Variables or a step's Config, persists it with the
// execution and restores it on approval resume. An execution started by a path that
// names no record (the registration hook) has none.
type RunRecord struct {
	StartedBy RunInitiator `json:"started_by"`
	Authority RunAuthority `json:"authority"`
	// Version is the semantic version that ran. A nested run (a workflow step, an error
	// workflow, a composite component) inherits the record without it; a nested run of
	// a called version that carries a publication (the version its caller's verified
	// Publication binds, or a published latest version a person's run of an unpublished
	// version calls) names that version here, and a nested run of an unpublished called
	// version names none.
	Version string `json:"version,omitempty"`
	// OwnerTenant is the tenant whose library holds the version, set only when it is
	// not the execution's own tenant. Nested workflow references of the execution
	// resolve in this tenant's store.
	OwnerTenant string `json:"owner_tenant,omitempty"`
	// Shared is true when the version was run through its owner tenant's share record
	// (WorkflowShareStore): a descendant of the owner ran the version the owner shares.
	// A run of a workflow the run tenant reaches only through a share is readable there
	// only when it was started that way.
	Shared bool `json:"shared,omitempty"`
	// FanoutID names the fan-out (RunFanout) that started the execution, one of the runs
	// a person started across several tenants at once. Empty for any other start.
	FanoutID string `json:"fanout_id,omitempty"`
	// GrantID names the automation grant a trigger-started grant run acts under (the
	// grant authority of a trigger bound to a grant). Empty for any other start.
	GrantID string `json:"grant_id,omitempty"`
	// Origin is what started the run, re-checked before every step (Epic #6900): the
	// person's account or the API key of a manual run, the trigger (its tenant and the
	// owner it fired for) of a trigger's run, the automation grant (its tenant) of a
	// grant's run. Nil when the start has no origin that can be re-checked (a
	// credential with no account, the registration hook) and on a record stored
	// before origins were recorded: such a run is not checked, and the script steps
	// it queues carry no origin, so the relay serves them nothing. It is never part of
	// an execution read (it can name a trigger's owner and the tenant holding a trigger
	// or grant): the engine stores it beside the record (storedOrigin) in the execution
	// payload and the approval checkpoint.
	Origin *business.RunOrigin `json:"-"`
}

// runRecordKey keys the record a caller names for the execution it starts.
type runRecordKey struct{}

// nestedRunRecordKey keys the record a running execution hands to the nested runs it
// starts.
type nestedRunRecordKey struct{}

// WithRunRecord returns a context naming rec as the record of the execution the caller
// is about to start with ExecuteWorkflow or ExecuteRestrictedWorkflowWithOptions. It
// applies to that execution only; the nested runs it starts inherit it without the
// version.
func WithRunRecord(ctx context.Context, rec RunRecord) context.Context {
	return context.WithValue(ctx, runRecordKey{}, &rec)
}

// takeRunRecord returns the record of the execution being started in runTenant and a
// context that no longer names the caller's record. A record the caller named wins;
// otherwise the record a parent execution handed down applies. OwnerTenant is cleared
// when it is runTenant itself.
func takeRunRecord(ctx context.Context, runTenant string) (*RunRecord, context.Context) {
	rec, _ := ctx.Value(runRecordKey{}).(*RunRecord)
	if rec != nil {
		ctx = context.WithValue(ctx, runRecordKey{}, (*RunRecord)(nil))
	} else {
		rec, _ = ctx.Value(nestedRunRecordKey{}).(*RunRecord)
	}
	if rec == nil {
		return nil, ctx
	}
	out := *rec
	if out.OwnerTenant == runTenant {
		out.OwnerTenant = ""
	}
	return &out, ctx
}

// withNestedRunRecord returns ctx carrying rec, without its version, for the nested
// runs an execution starts.
func withNestedRunRecord(ctx context.Context, rec *RunRecord) context.Context {
	if rec == nil {
		return ctx
	}
	nested := copyRunRecord(rec)
	nested.Version = ""
	return context.WithValue(ctx, nestedRunRecordKey{}, nested)
}

// DefinitionTenant is the tenant that owns the definition the execution runs: the
// owner tenant of the version (RunRecord.OwnerTenant) when it is not the execution's
// tenant, otherwise the execution's own tenant. Nested workflow references resolve
// in this tenant's store, and a published run's script steps read their library
// scripts from it.
func (we *WorkflowExecution) DefinitionTenant() string {
	if we.Record != nil && we.Record.OwnerTenant != "" {
		return we.Record.OwnerTenant
	}
	return we.TenantID
}

// copyRunRecord returns a copy of rec, or nil.
func copyRunRecord(rec *RunRecord) *RunRecord {
	if rec == nil {
		return nil
	}
	c := *rec
	return &c
}

// ErrExecutingVersionOwnerMismatch is returned when the tenant a caller names as the
// owner of the executing version (WithExecutingVersionOwnedBy) is not the owner tenant
// of the run record it names (WithRunRecord). The Publication is verified in the first
// and the definition (nested references, published script steps) is read from the
// second, so the two must be one value.
var ErrExecutingVersionOwnerMismatch = errors.New("the executing version's owner tenant and the run record's owner tenant differ")

// checkVersionOwner refuses a start whose named executing version is owned by a
// tenant other than the one the run record names. Both are compared after dropping
// an owner equal to the run tenant, and a missing record counts as no owner. A start
// that names no executing version has no Publication to bind and is not checked.
func checkVersionOwner(runTenant string, version *VersionedWorkflow, versionOwner string, record *RunRecord) error {
	if version == nil {
		return nil
	}
	if versionOwner == runTenant {
		versionOwner = ""
	}
	recordOwner := ""
	if record != nil {
		recordOwner = record.OwnerTenant
	}
	if versionOwner != recordOwner {
		return ErrExecutingVersionOwnerMismatch
	}
	return nil
}

// derivedExecution builds an execution the engine derives from we inside the same run
// (a fan-out worker). It keeps what decides where the run acts and whose definition it
// runs — the run tenant and a copy of the run record, so DefinitionTenant and the
// nested references it resolves stay the parent's — and starts with a copy of the
// parent's variables and no step results. Every execution derived from a parent is
// built here; TestDerivedExecutions_KeepTheRunRecord guards that no literal drops the
// record.
func (we *WorkflowExecution) derivedExecution(id, name string, ctx context.Context) *WorkflowExecution {
	return &WorkflowExecution{
		ID:           id,
		WorkflowName: name,
		TenantID:     we.TenantID,
		Record:       copyRunRecord(we.Record),
		// A worker of a grant-bound run stays bound to the grant (guard, ceiling,
		// shared bounds); it has no Publication, so its script steps are
		// refused as in a plain run.
		Restricted: we.Restricted,
		noScripts:  true,
		stepPerms:  we.stepPerms,
		// A worker calls workflows as its parent does: at the versions the parent's
		// verified Publication binds.
		callsBound:  we.callsBound,
		boundCalls:  we.boundCalls,
		Status:      StatusPending,
		StartTime:   time.Now(),
		StepResults: make(map[string]StepResult),
		Variables:   we.GetVariables(),
		Context:     ctx,
	}
}
