// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const automationActionScriptList = "automation.script.list"

// AutomationScriptEntry is one script visible to the run with the evaluator's state
// for its latest version.
type AutomationScriptEntry struct {
	ScriptID     string               `json:"script_id"`
	Name         string               `json:"name"`
	Version      string               `json:"version"`
	OwnerTenant  string               `json:"owner_tenant"`
	State        ContentDecisionState `json:"state"`
	Reason       string               `json:"reason,omitempty"`
	ApprovalHash string               `json:"approval_hash,omitempty"`
}

// automationScriptEnv is what the script list route needs from the server.
type automationScriptEnv struct {
	repo      *script.TenantScriptRepository
	evaluator *ContentApprovalEvaluator
}

// automationScriptEnv gathers the library and the approval evaluator the script list
// route depends on. An error means a dependency is not wired.
func (s *Server) automationScriptEnv() (*automationScriptEnv, error) {
	repo, ok := s.ScriptRepository().(*script.TenantScriptRepository)
	if !ok || repo == nil {
		return nil, errors.New("the script library is not tenant-resolved")
	}
	if s.tenantManager == nil {
		return nil, errors.New("tenant manager is not wired")
	}
	ev, err := NewContentApprovalEvaluator(s.ContentApprovalStore(),
		NewConfigServiceTrustedKeyResolver(s.configService))
	if err != nil {
		return nil, err
	}
	return &automationScriptEnv{repo: repo, evaluator: ev}, nil
}

// libraryChain is the run tenant's library chain, capped at the tenant of the grant
// record the run was begun under.
func (s *Server) libraryChain(ctx context.Context, run *RunBinding) ([]string, error) {
	return tenant.LibraryChain(ctx, s.tenantManager, run.TenantID, run.GrantTenantID)
}

// registerAutomationQueueGuards registers on the run queue the guard that cancels a
// command whose run has ended or whose grant is revoked or expired, and the lookup
// that refuses a script with an API scope on an entry that carries no API access
// (one queued before a grant run's relay scope came from its content, Epic #6900).
// Both are re-read from the durable stores on every call, so a revocation or an end
// is seen by the next dequeue or dispatch. Registering the same functions again is
// harmless.
func (s *Server) registerAutomationQueueGuards() {
	q := s.runExecutionQueue
	q.SetGuardResolver(s.automationRunGuard)
	q.SetPrivilegeScopeLookup(s.automationScopeLookup)
}

// automationRunGuard fails unless the run is the grant's, is open, the grant is
// neither revoked nor expired, and the run tenant may still be reached by it (it
// exists, is active and lies in the grant's reach: the reach part of the one start
// check, mayTriggerIn, Epic #6900). It is the origin check of a grant's own run: the
// engine calls it before every step and the queue at dequeue and before dispatch.
func (s *Server) automationRunGuard(ctx context.Context, runID, grantID string) error {
	grantStore, runStore := s.grantStoreOrNil(), s.automationRunStore()
	if grantStore == nil || runStore == nil {
		return errors.New("automation stores are not wired")
	}
	run, err := runStore.findByID(ctx, runID)
	if err != nil {
		return errors.New("the automation run is not available")
	}
	if run.GrantID != grantID {
		return errors.New("the run does not belong to the grant")
	}
	if !run.Open(runStore.now()) {
		return errors.New("the automation run has ended")
	}
	grant, err := grantStore.Get(ctx, run.GrantTenantID, grantID)
	if err != nil {
		return errors.New("the automation grant is not available")
	}
	if reason := grantRefusalReason(grant, grantStore.now()); reason != "" {
		return errors.New("the automation grant is no longer valid")
	}
	reason, err := s.mayTriggerIn(ctx, runStart{origin: runOriginGrant, tenant: run.TenantID}, &runStartPlan{grant: grant}, run.TenantID)
	switch {
	case err != nil:
		return errors.New("the run tenant could not be checked")
	case reason != "":
		return errors.New("the run tenant is no longer reachable by the grant")
	}
	return nil
}

// automationScopeLookup returns the permissions beyond the script basic set in the
// effective permission list of the pinned version vs, held in ownerTenant's
// library. The queue refuses an entry without API access when it is non-empty; an
// entry whose scope is decided from its content holds its list instead. A failed
// read fails the lookup (closed).
func (s *Server) automationScopeLookup(ctx context.Context, ownerTenant string, vs *script.VersionedScript) ([]string, error) {
	store := s.PrivilegeStore()
	if store == nil {
		return nil, errors.New("permission list store is not wired")
	}
	st, err := scriptVersionPerms(ctx, store, ownerTenant, vs)
	if err != nil {
		return nil, err
	}
	return st.beyondBasic(), nil
}

// handleAutomationListScripts handles GET /api/v1/automation/runs/{run_id}/scripts. It
// lists the scripts the run tenant sees through its library chain (ListInherited),
// each with its owner tenant and the evaluator's state for its latest version.
func (s *Server) handleAutomationListScripts(w http.ResponseWriter, r *http.Request) {
	run := automationRunFromContext(r.Context())
	if run == nil {
		s.writeErrorResponse(w, http.StatusForbidden, "The automation run does not permit this request", "AUTOMATION_RUN_DENIED")
		return
	}
	env, err := s.automationScriptEnv()
	if err != nil {
		s.writeAutomationUnavailable(w, "Automation script list: dependencies are not wired", err)
		return
	}
	entries, err := s.listGrantScripts(r.Context(), run, env)
	if err != nil {
		s.writeAutomationUnavailable(w, "Automation script list failed", err)
		return
	}
	s.emitAutomationAudit(r.Context(), run.GrantID, run.ID, run.TenantID, run.GrantTenantID, run.EventRef,
		automationActionScriptList, business.AuditResultSuccess,
		auditDetail{Key: "script_count", Value: strconv.Itoa(len(entries))})
	s.writeSuccessResponse(w, entries)
}

func (s *Server) listGrantScripts(ctx context.Context, run *RunBinding, env *automationScriptEnv) ([]AutomationScriptEntry, error) {
	chain, err := s.libraryChain(ctx, run)
	if err != nil {
		return nil, err
	}
	listed, err := env.repo.ListInherited(ctx, chain, nil)
	if err != nil {
		return nil, err
	}
	entries := make([]AutomationScriptEntry, 0, len(listed))
	for _, m := range listed {
		entry, err := s.scriptEntry(ctx, run, env, chain, m)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// scriptEntry evaluates the latest version of one listed script. An evaluation that
// fails is shown as denied, the state a run would meet; a library read that fails is
// an error.
func (s *Server) scriptEntry(ctx context.Context, run *RunBinding, env *automationScriptEnv, chain []string, m *script.InheritedScriptMetadata) (AutomationScriptEntry, error) {
	entry := AutomationScriptEntry{ScriptID: m.ID, Name: m.Name, OwnerTenant: m.OwnerTenant, State: ContentDecisionDenied}
	vs, owner, err := env.repo.ResolveInherited(ctx, chain, m.ID, "")
	if err != nil {
		return entry, err
	}
	if vs == nil || vs.Metadata == nil || vs.Metadata.Version == nil {
		return entry, nil
	}
	entry.Version, entry.OwnerTenant = vs.Metadata.Version.String(), owner
	d, evalErr := env.evaluator.Evaluate(ctx, run.TenantID, vs, owner)
	entry.State, entry.ApprovalHash = d.State, d.ApprovalHash
	if evalErr == nil {
		// A reason that is not an approval may name the library's state or quote the
		// script header: the grant client sees only what a caller may (Epic #6900).
		entry.Reason = d.Reason
		if d.State != ContentDecisionApproved {
			entry.Reason = workflow.CallerApprovalReason(d.Reason)
		}
	}
	return entry, nil
}
