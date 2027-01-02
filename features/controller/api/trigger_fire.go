// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/cfgis/cfgms/features/tenant"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/cache"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// The one start check of a workflow run (Epic #6900). A run is a trigger of content:
// whoever starts it — a person (a manual run), a schedule or event trigger a person set
// up, a person's run now of such a trigger, or an automation grant — authorizeRunStart
// decides, and nothing else is checked at start, that the origin is not revoked (the
// trigger is active and its owner's account exists, or its owner was deleted without
// having been root-bound; the grant is neither revoked nor expired), that the origin
// may trigger the content in each run tenant, and that the content is the content the
// start names (a pinned version exists, its Publication verifies now and its content
// hash is the pinned one; a grant's content is approved for automation). What the run
// may do is not decided here: it comes from the content version's permission list,
// which the engine resolves and enforces.
//
// Every start path calls it: AuthorizeTriggerFire (the fire-time point the cron
// scheduler, in-process event processing and the run-now route reach through
// trigger.Firer), the manual run and fan-out (launchManualRun) and the automation grant's
// workflow route (handleAutomationPostWorkflowRun). It fails closed.

// triggerFireAuditAction is the audit action of every trigger fire.
const triggerFireAuditAction = "trigger.fire"

// Errors of loadPublishedVersion.
var (
	errPinnedVersionNotFound = errors.New("pinned workflow version not found")
	// errPinnedVersionUnreadable: the version could not be read, or its Publication could
	// not be checked, so whether it can run is not known.
	errPinnedVersionUnreadable  = errors.New("pinned workflow version could not be read")
	errPinnedVersionNotVerified = errors.New("pinned workflow version is not published")
	// errPinnedVersionCallsUnbound: the version calls other workflows and its
	// Publication binds none of them (callsUnbound): published before bindings existed.
	errPinnedVersionCallsUnbound = errors.New("pinned workflow version calls workflows its publication does not bind")
)

// loadPublishedVersion loads exactly version of name from tenantID's workflow store,
// verifies its stored Publication now and returns it with its current canonical content
// hash (the hash the Publication covers, workflow.CanonicalWorkflowHash) and the tenant
// that owns it. It is the one "load version X and verify its Publication" step of both
// the trigger set-up check (which pins the hash) and the start check (which compares
// it). An unparsable version or a missing one is errPinnedVersionNotFound; one that, or
// whose Publication's signer, could not be read is errPinnedVersionUnreadable; a version that
// calls other workflows its Publication does not bind is errPinnedVersionCallsUnbound; a
// version without a Publication, whose Publication no longer verifies or whose content
// cannot be hashed is errPinnedVersionNotVerified. A script-run workflow is never read
// from the store: it is derived from the script library (loadScriptRunVersion).
func (s *Server) loadPublishedVersion(ctx context.Context, store cfgconfig.ConfigStore, tenantID, name, version string) (*workflow.VersionedWorkflow, string, string, error) {
	if scriptID, ok := scriptRunID(name); ok {
		return s.loadScriptRunVersion(ctx, tenantID, scriptID, version)
	}
	vw, err := readPinnedVersion(ctx, store, tenantID, name, version)
	if err != nil {
		return nil, "", "", err
	}
	if callsUnbound(vw) {
		return nil, "", "", errPinnedVersionCallsUnbound
	}
	hash, err := s.publishedContentHash(ctx, tenantID, vw)
	if err != nil {
		return nil, "", "", err
	}
	return vw, hash, tenantID, nil
}

// readPinnedVersion reads exactly version of name from tenantID's workflow store:
// errPinnedVersionNotFound when it is not stored there, and
// errPinnedVersionUnreadable when the read failed, which says nothing about the version. A
// stored version that does not decode is unreadable too, for as long as its record stays so:
// its trigger is not marked cannot_run, and its fires, each refused with
// authorization_unavailable, never make error_handling stop the schedule
// (FireRecord.countsFor); setting the trigger to another version ends it. The flat-file store also fails the read of a name that no
// store takes (scriptRefNamesStoredObject) or that is too long for its file: such a version
// is not found.
func readPinnedVersion(ctx context.Context, store cfgconfig.ConfigStore, tenantID, name, version string) (*workflow.VersionedWorkflow, error) {
	sv, err := workflow.ParseSemanticVersion(version)
	if err != nil {
		return nil, errPinnedVersionNotFound
	}
	if store == nil {
		return nil, errPinnedVersionUnreadable
	}
	vw, err := workflow.NewWorkflowStore(store, tenantID).GetWorkflow(ctx, name, *sv)
	switch {
	case err == nil:
		return vw, nil
	case configMissing(err), !scriptRefNamesStoredObject(name), errors.Is(err, syscall.ENAMETOOLONG):
		return nil, errPinnedVersionNotFound
	}
	return nil, fmt.Errorf("%w: %w", errPinnedVersionUnreadable, err)
}

// loadScriptRunVersion is loadPublishedVersion for the one-step workflow of script
// scriptID at version (Epic #6900): built from the script version tenantID's library
// chain holds, published while a person's tapped publish or approval of that script
// version holds (scriptVersionPublished), owned by the tenant whose library holds the
// script. A version the chain does not hold, or that cannot run as a workflow, is
// errPinnedVersionNotFound; one no person published with a tap is
// errPinnedVersionNotVerified; when the library, or whether the version is published,
// cannot be read now, errPinnedVersionUnreadable.
func (s *Server) loadScriptRunVersion(ctx context.Context, tenantID, scriptID, version string) (*workflow.VersionedWorkflow, string, string, error) {
	if !isExactScriptVersion(version) {
		return nil, "", "", errPinnedVersionNotFound
	}
	// A trigger resolves in its own tenant's request: a script id two libraries of its
	// chain hold is ambiguous, and not found for the trigger.
	c, err := s.deriveScriptRun(ctx, workflowRunScope{tenant: tenantID, ceiling: tenantID}, scriptID, version)
	switch {
	case errors.Is(err, errScriptRunUnavailable):
		return nil, "", "", fmt.Errorf("%w: %w", errPinnedVersionUnreadable, err)
	case scriptNotFoundClause(err, scriptID, version) != "":
		return nil, "", "", errPinnedVersionNotFound
	case err != nil || !c.published:
		return nil, "", "", errPinnedVersionNotVerified
	}
	return c.vw, c.hash, c.owner, nil
}

// publishedContentHash verifies vw's stored Publication now in owner, the tenant that
// holds vw, and returns vw's canonical content hash. A version without a Publication,
// whose Publication does not verify or whose content cannot be hashed is
// errPinnedVersionNotVerified; when the check could not be made
// (workflow.ErrPublicationCheckUnavailable), errPinnedVersionUnreadable.
func (s *Server) publishedContentHash(ctx context.Context, owner string, vw *workflow.VersionedWorkflow) (string, error) {
	if vw == nil || vw.Publication == nil {
		return "", errPinnedVersionNotVerified
	}
	if err := s.VerifyWorkflowPublication(ctx, owner, vw); errors.Is(err, workflow.ErrPublicationCheckUnavailable) {
		return "", fmt.Errorf("%w: %w", errPinnedVersionUnreadable, err)
	} else if err != nil {
		return "", errPinnedVersionNotVerified
	}
	hash, err := workflow.CanonicalWorkflowHash(vw)
	if err != nil {
		return "", errPinnedVersionNotVerified
	}
	return hash, nil
}

func fireRefused(reason string) *trigger.FireRefusal {
	return &trigger.FireRefusal{Reason: reason}
}

// runOrigin is who starts a run.
type runOrigin string

const (
	// runOriginPerson: a person's manual run of a version (or one target of a fan-out).
	runOriginPerson runOrigin = "person"
	// runOriginTrigger: a schedule or event trigger a person set up fires, or a person
	// runs it now. The run's origin is the trigger either way.
	runOriginTrigger runOrigin = "trigger"
	// runOriginGrant: an automation grant starts a workflow through its run binding.
	runOriginGrant runOrigin = "grant"
)

// Refusal reasons of a person's start (the trigger and grant ones are trigger.FireReason*).
const (
	// runStartReasonNotPermitted: the person may not trigger the content in the run
	// tenant (workflow:execute).
	runStartReasonNotPermitted = "not_permitted"
)

// Reasons a running run's origin is no longer live that the start check never gives
// (RunOriginLive). Like every reason, they name no tenant.
const (
	// runReasonPersonDeleted: the account that started the run no longer exists.
	runReasonPersonDeleted = "person_deleted"
	// runReasonPersonDisabled: the account that started the run is disabled.
	runReasonPersonDisabled = "person_disabled"
	// runReasonKeyRevoked: the API key that started the run is deleted or expired.
	runReasonKeyRevoked = "api_key_revoked"
	// runReasonTriggerDeleted: the trigger that started the run no longer exists.
	runReasonTriggerDeleted = "trigger_deleted"
	// runReasonTriggerReclaimed: the trigger was claimed by someone else since it
	// fired: a new set-up, whose owner did not start this run.
	runReasonTriggerReclaimed = "trigger_reclaimed"
	// runReasonTriggerSetUpAgain: the trigger was set up again since the run started
	// (claimed by its owner, its set-up updated, or deleted and created again under
	// the same id): a new set-up, which did not start this run.
	runReasonTriggerSetUpAgain = "trigger_set_up_again"
	// runReasonOriginUnknown: the stored origin is not a known origin.
	runReasonOriginUnknown = "origin_unknown"
)

// errRunOriginUnavailable: whether a running run's origin is live could not be decided.
var errRunOriginUnavailable = errors.New("run origin liveness could not be decided")

// runStart is one start authorizeRunStart decides.
type runStart struct {
	origin runOrigin
	// person is the person who starts the run: the acting principal of a person's start,
	// and the caller of a trigger's run now (nil for a schedule, webhook or SIEM fire).
	person *Principal
	// trig is the trigger as stored now (trigger origin).
	trig *trigger.Trigger
	// grantTenant and grantID name the grant a grant-origin run acts under.
	grantTenant, grantID string
	// tenant is the run tenant of a person or grant start, already admitted by the
	// route's tenant targeting (person) or fixed by the run binding (grant). A trigger's
	// run tenants come from its scope.
	tenant string
	// content is what runs. A trigger's content is its pinned version, loaded here.
	content runContent // env is the workflow environment a caller already checked (the grant route); nil
	// reads it when it is needed.
	env *automationWorkflowEnv
	// permission is what a person's start needs in the run tenant; "" is
	// workflow:execute. Only a running direct script run names another
	// (steward:execute-scripts), from its stored origin.
	permission string
	// alsoUnder is set by relayStart for a start a run asks through the relay: the
	// grants that run acts under, read now, beyond the grant the start itself acts under.
	// A start made by a run passes every grant that applies: each must reach every
	// target, and the content must be approved for automation.
	alsoUnder []*AutomationGrant
	// automatic is set by relayStart for a start a trigger's run asks through the relay
	// when no grant applies to it: the start stays a person start, and the version it
	// names is held to the rule of a trigger's run, published with a Publication that
	// verifies now and that binds every workflow it calls.
	automatic bool
}

// runsOnlyItsVersion reports whether the start runs only a version a pin, a share, an
// approval or a trigger's rule covers: a trigger's fire or run now, a start under an
// automation grant, a run of a version pinned by its owner's share, and a start a
// trigger's run asks through the relay (automatic). Such a start calls other workflows
// only at the versions its version's Publication binds.
func (st runStart) runsOnlyItsVersion(plan *runStartPlan) bool {
	return st.origin == runOriginTrigger || st.origin == runOriginGrant ||
		st.actsUnderGrant(plan) || st.content.pinnedHash != "" || st.automatic
}

// actsUnderGrant reports whether the start runs under a grant: a grant start or a
// trigger under grant authority (plan.grant), or a relay start held to the grant rule.
func (st runStart) actsUnderGrant(plan *runStartPlan) bool {
	return plan.grant != nil || len(st.alsoUnder) > 0
}

// targetDecision decides one run tenant of a start: mayTriggerIn, then the reach of
// every further grant a relay start must pass (alsoUnderReach).
func (s *Server) targetDecision(ctx context.Context, start runStart, plan *runStartPlan, tenantID string) (string, error) {
	if reason, err := s.mayTriggerIn(ctx, start, plan, tenantID); err != nil || reason != "" {
		return reason, err
	}
	return s.alsoUnderReach(ctx, start, tenantID)
}

// alsoUnderReach decides tenantID for the further grants a relay start must pass
// (alsoUnder): "" when each reaches it, else the drop reason. An error is a failed
// ancestry read.
func (s *Server) alsoUnderReach(ctx context.Context, start runStart, tenantID string) (string, error) {
	for _, grant := range start.alsoUnder {
		if reason, err := s.grantReachDecision(ctx, grant, tenantID); err != nil || reason != "" {
			return reason, err
		}
	}
	return "", nil
}

// personPermission is the permission a person's start needs in the run tenant.
func (st runStart) personPermission() string {
	if st.permission == "" {
		return triggerSetupPermission
	}
	return st.permission
}

// runContent is the content of a person or grant start.
type runContent struct {
	vw *workflow.VersionedWorkflow
	// owner is the tenant whose library holds vw.
	owner string
	// pinnedHash is the content hash the start pins (a share record pins the version its
	// owner shares); "" pins none: a person's run of a version of their own library runs
	// that version as stored, and a Publication it carries must verify at the start.
	pinnedHash string
}

// runStartPlan is what an allowed start runs: the target tenants, the tenants dropped
// with the reason, the version and, under a grant, the grant read now and the approval
// decision of the version.
type runStartPlan struct {
	targets []string
	dropped []trigger.FireDroppedTenant
	version *workflow.VersionedWorkflow
	// versionOwner is the tenant that owns version: the trigger's tenant, or for a
	// script-run workflow the tenant whose library holds the script.
	versionOwner string
	owner        *account
	grant        *AutomationGrant
	approval     Decision
}

// authorizeRunStart is the one start check (see the top of this file). The checks run in
// this order and the first that fails refuses the start: a start a script asks through
// the relay is held to every grant its run acts under (relayStart, which reads only that
// run's own trigger and grants); a trigger's run-now caller who is not its owner may
// trigger in every tenant of the scope, and a relay caller's grants reach each of them
// (runNowCallerRefusal, before anything else about the trigger is read); the origin is live (for a
// trigger: active, owned, pinned, its owner's account read fresh exists or the owner was
// deleted without having been root-bound (deletedFireOwner: an owner who cannot be shown
// not root-bound runs only a root-tenant trigger, and stops any other after
// ownerMissingStopAfter); a disabled owner or one who lost a permission keeps the
// trigger running until an administrator revokes it — and
// under grant authority the bound grant read fresh is usable; for a grant: the grant read
// fresh is usable); the run tenants (a trigger's scope, read now; else the one run
// tenant); for each, the origin may trigger there (a person: personMayTriggerIn; a
// trigger's owner: ownerReachAllows, the root-tenant rule only, or under grant authority
// the grant's reach) and a tenant where it may not
// is dropped, with none left the start is refused; a trigger fired for an event is
// narrowed to the event's tenant; the content (a trigger's pinned version exists, its Publication verifies
// now and its content hash is the pinned one; a person's pinned version likewise, and a
// person's unpinned version that carries a Publication verifies now; a trigger's, a
// grant's and a pinned version calls other workflows only when its Publication binds
// them, and every start of a version whose Publication binds the workflows it calls
// passes only while each bound version, at every depth, verifies; under a
// grant the version is approved for automation in every target). On a refusal the plan
// is nil before the targets are resolved and carries the targets and dropped tenants
// after.
func (s *Server) authorizeRunStart(ctx context.Context, start runStart) (*runStartPlan, *trigger.FireRefusal) {
	start, refusal := s.relayStart(ctx, start)
	if refusal != nil {
		return nil, refusal
	}
	// A run-now caller who is not the owner is decided first, so a caller who may not
	// trigger the run learns nothing about the trigger, its owner or its grant.
	if refusal := s.runNowCallerRefusal(ctx, start); refusal != nil {
		return nil, refusal
	}
	plan, refusal := s.runStartOrigin(ctx, start)
	if refusal != nil {
		return nil, refusal
	}
	candidates, dropped, refusal := s.runStartCandidates(ctx, start, plan)
	if refusal != nil {
		return nil, refusal
	}
	plan.dropped = dropped
	for _, c := range candidates {
		reason, err := s.targetDecision(ctx, start, plan, c)
		if err != nil {
			return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
		}
		if reason != "" {
			plan.dropped = append(plan.dropped, trigger.FireDroppedTenant{Tenant: c, Reason: reason})
			continue
		}
		plan.targets = append(plan.targets, c)
	}
	if refusal := narrowTargets(ctx, start, plan); refusal != nil {
		return plan, refusal
	}
	if refusal := s.runStartContent(ctx, start, plan); refusal != nil {
		return plan, refusal
	}
	return plan, nil
}

// runStartOrigin checks that a start names its content and that the origin is live
// (originLiveness), and returns the plan it starts.
func (s *Server) runStartOrigin(ctx context.Context, start runStart) (*runStartPlan, *trigger.FireRefusal) {
	if start.origin != runOriginTrigger && start.content.vw == nil ||
		start.origin == runOriginGrant && start.content.owner == "" {
		return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	return s.originLiveness(ctx, start)
}

// originLiveness is the liveness part of the start check, the one both a start and a
// running run decide (RunOriginLive): the origin is live and the plan it acts under
// is returned (the trigger's owner account and, under a grant, the grant read now).
func (s *Server) originLiveness(ctx context.Context, start runStart) (*runStartPlan, *trigger.FireRefusal) {
	plan := &runStartPlan{}
	switch start.origin {
	case runOriginPerson:
		if start.person == nil || start.tenant == "" {
			return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
		}
		return plan, nil
	case runOriginGrant:
		if start.tenant == "" {
			return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
		}
		grant, refusal := s.readGrant(ctx, start.grantTenant, start.grantID, nil)
		plan.grant = grant
		return plan, refusal
	case runOriginTrigger:
		return s.triggerOrigin(ctx, start.trig)
	}
	return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
}

// triggerOrigin checks what the trigger itself records (active, owned, pinned), then its
// owner's account and, under grant authority, its grant, both read fresh.
func (s *Server) triggerOrigin(ctx context.Context, trig *trigger.Trigger) (*runStartPlan, *trigger.FireRefusal) {
	if trig == nil || trig.TenantID == "" {
		return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	if refusal := fireStateRefusal(trig); refusal != nil {
		return nil, refusal
	}
	acct, refusal := s.fireOwner(ctx, trig)
	if refusal != nil {
		return nil, refusal
	}
	plan := &runStartPlan{owner: acct}
	if trig.EffectiveAuthorityKind() == trigger.AuthorityGrant {
		if trig.Authority.GrantTenant == "" || trig.Authority.GrantID == "" {
			return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
		}
		if plan.grant, refusal = s.readGrant(ctx, trig.Authority.GrantTenant, trig.Authority.GrantID, trig.LastFire); refusal != nil {
			return nil, refusal
		}
	}
	return plan, nil
}

// runStartCandidates is the run tenants a start decides: a trigger's scope, read now,
// with the tenants dropped before any may-trigger decision (tenantsForScope); the one run
// tenant of any other start.
func (s *Server) runStartCandidates(ctx context.Context, start runStart, plan *runStartPlan) ([]string, []trigger.FireDroppedTenant, *trigger.FireRefusal) {
	if start.origin != runOriginTrigger {
		return []string{start.tenant}, nil, nil
	}
	return s.scopeTargetCandidates(ctx, plan.owner, start.trig)
}

// mayTriggerIn decides one run tenant: "" when the origin may trigger the content there,
// else the drop reason. For a trigger, the tenant must also be one the trigger may run in
// (fireTenantState). An error means the decision could not be made.
func (s *Server) mayTriggerIn(ctx context.Context, start runStart, plan *runStartPlan, tenantID string) (string, error) {
	switch start.origin {
	case runOriginPerson:
		ok, err := s.personMayActIn(ctx, start.person, start.personPermission(), tenantID, start.tenant)
		if err != nil || ok {
			return "", err
		}
		return runStartReasonNotPermitted, nil
	case runOriginGrant:
		if s.tenantManager == nil {
			return "", errors.New("tenant manager is not wired")
		}
		// The run tenant must exist and be active (as its own subtree root, so only its
		// state is read), then lie in the grant's reach.
		if reason, err := s.fireTenantState(ctx, tenantID, tenantID); err != nil || reason != "" {
			return reason, err
		}
		return s.grantReachDecision(ctx, plan.grant, tenantID)
	}
	return s.fireTargetDecision(ctx, plan.owner, plan.grant, start.trig.TenantID, tenantID)
}

// narrowTargets narrows a trigger's plan to the event's mapped tenant when ctx carries
// one, and refuses a plan with no target left.
func narrowTargets(ctx context.Context, start runStart, plan *runStartPlan) *trigger.FireRefusal {
	if eventTenant, ok := trigger.EventTenant(ctx); ok && start.origin == runOriginTrigger {
		if refusal := narrowToEventTenant(plan, eventTenant); refusal != nil {
			return refusal
		}
	}
	if len(plan.targets) == 0 {
		return fireRefused(noTargetReason(start.origin, plan.dropped))
	}
	return nil
}

// runNowCallerRefusal checks the caller of a trigger's run now, before anything about the
// trigger is read: the trigger's owner (start.person.ID) is the trigger's own origin and
// needs nothing more; anyone else must pass personMayTriggerIn in every tenant the
// trigger's scope names, read now (cut like the targets, scopeCandidates), and a script
// of a run under grants (start.alsoUnder, set by relayStart) must also have every such
// tenant in the reach of each of them. A refusal is the caller's (FireRefusal.Caller):
// never stored on the trigger, never a stop.
func (s *Server) runNowCallerRefusal(ctx context.Context, start runStart) *trigger.FireRefusal {
	if start.origin != runOriginTrigger || !trigger.IsRunNow(ctx) || start.trig == nil {
		return nil
	}
	refused := &trigger.FireRefusal{Reason: trigger.FireReasonRunNowNotPermitted, Caller: true}
	if start.person == nil || start.person.ID == "" {
		return refused
	}
	if start.person.ID == start.trig.Owner {
		return nil
	}
	if !s.hasPermission(start.person, triggerSetupPermission) {
		return refused
	}
	ok, err := s.callerMayTriggerInScope(ctx, start)
	if err != nil {
		s.logger.Warn("Trigger run now: caller check failed",
			"trigger_id", logging.RedactedID(start.trig.ID), "error", logging.SanitizeLogValue(err.Error()))
		return &trigger.FireRefusal{Reason: trigger.FireReasonAuthorizationUnavailable, Caller: true}
	}
	if !ok {
		return refused
	}
	return nil
}

// callerMayTriggerInScope reports whether the run-now caller start.person passes
// personMayTriggerIn, and every grant of start.alsoUnder reaches, each tenant
// start.trig's scope names, read now and cut like the targets. An error is a failed read.
func (s *Server) callerMayTriggerInScope(ctx context.Context, start runStart) (bool, error) {
	tenants, _, err := s.scopeCandidates(ctx, start.trig)
	if err != nil {
		return false, err
	}
	if len(tenants) > workflow.MaxRunFanoutTargets {
		tenants = tenants[:workflow.MaxRunFanoutTargets]
	}
	for _, tenantID := range tenants {
		if ok, err := s.personMayTriggerIn(ctx, start.person, tenantID, ""); err != nil || !ok {
			return false, err
		}
		if reason, err := s.alsoUnderReach(ctx, start, tenantID); err != nil || reason != "" {
			return false, err
		}
	}
	return true, nil
}

// personMayTriggerIn reports whether p, a person, may trigger a run in tenantID. It needs
// workflow:execute; for an account, read fresh, the check a trigger's owner passes
// (ownerMayRunIn: enabled, not a root agent, the permission in tenantID, and the
// root-tenant crossing rule). A principal without an account (an API key) may act in its
// own tenant's subtree, and a principal of the root tenant below the root tenant only
// under an active ADR-025 crossing. A principal with neither an account nor a tenant (an
// unbound admin credential) may act only in admitted, the run tenant the request's tenant
// targeting already decided for it ("" for none). An error is a failed read.
func (s *Server) personMayTriggerIn(ctx context.Context, p *Principal, tenantID, admitted string) (bool, error) {
	return s.personMayActIn(ctx, p, triggerSetupPermission, tenantID, admitted)
}

// personMayActIn is personMayTriggerIn for any permission.
func (s *Server) personMayActIn(ctx context.Context, p *Principal, permission, tenantID, admitted string) (bool, error) {
	if p == nil || tenantID == "" || !s.hasPermission(p, permission) {
		return false, nil
	}
	if p.AccountBound {
		acct, err := s.loadAccountByIDFresh(ctx, p.ID)
		if err != nil || acct == nil {
			return false, err
		}
		return s.accountMayActIn(ctx, acct, permission, tenantID)
	}
	return s.unboundMayTriggerIn(ctx, p, tenantID, admitted)
}

// RunOriginLive decides whether origin, the stored origin of a run that already
// started, is still live for that run in tenantID (Epic #6900): "" when it is, else the
// reason it is not. An error means it could not be decided (a store read failed); the
// caller fails closed. It is the liveness part of the one start check, read fresh on
// every call (no cache): the origin is rebuilt from the durable stores (runningStart),
// decided by originLiveness, and must still be one that may trigger in tenantID
// (mayTriggerIn). Content is not decided again: the run keeps the content it started.
// The relay calls it on every relay call, the dispatcher before each send and the
// engine before each workflow step.
func (s *Server) RunOriginLive(ctx context.Context, origin business.RunOrigin, tenantID string) (string, error) {
	if !origin.Known() {
		return runReasonOriginUnknown, nil
	}
	refusal := s.runningRefusal(ctx, origin, tenantID)
	if refusal == nil && origin.By != nil {
		// A trigger run now by someone other than its owner stays live only while that
		// person does too, decided from the run's start like the trigger itself.
		by := *origin.By
		by.StartedAt, by.By = origin.StartedAt, nil
		return s.RunOriginLive(ctx, by, tenantID)
	}
	switch {
	case refusal == nil:
		return "", nil
	case refusal.Reason == trigger.FireReasonAuthorizationUnavailable:
		return "", errRunOriginUnavailable
	}
	return refusal.Reason, nil
}

// runningRefusal is RunOriginLive's decision for origin itself: the origin rebuilt
// from the stores (runningStart, which also ends a trigger run whose trigger was made
// inactive or revoked since it started), its liveness (originLiveness) and its reach in
// tenantID (mayTriggerIn). A trigger's owner disabled since the run started does not end
// it: a trigger keeps running through its owner's access change until an administrator
// revokes it.
func (s *Server) runningRefusal(ctx context.Context, origin business.RunOrigin, tenantID string) *trigger.FireRefusal {
	start, refusal := s.runningStart(ctx, origin, tenantID)
	if refusal != nil {
		return refusal
	}
	plan, refusal := s.originLiveness(ctx, start)
	if refusal != nil {
		return refusal
	}
	reason, err := s.mayTriggerIn(ctx, start, plan, tenantID)
	if err != nil {
		return fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	return fireRefusedIf(reason)
}

// disabledSince reports whether something last disabled at disabledAt was disabled at
// or after startedAt, the start of a run: that revocation ended the run for good.
func disabledSince(disabledAt, startedAt time.Time) bool {
	return !disabledAt.IsZero() && !disabledAt.Before(startedAt)
}

// fireRefusedIf is the refusal with reason, or nil for "".
func fireRefusedIf(reason string) *trigger.FireRefusal {
	if reason == "" {
		return nil
	}
	return fireRefused(reason)
}

// runningStart rebuilds the start a running run's origin made, read fresh from the
// durable stores: a person's account or an API key as a principal, the trigger as
// stored now (it must still be owned by the owner it fired for), a grant by its
// tenant and ID. A gone person, key or trigger refuses with its reason.
func (s *Server) runningStart(ctx context.Context, origin business.RunOrigin, tenantID string) (runStart, *trigger.FireRefusal) {
	switch origin.Kind {
	case business.RunOriginPerson, business.RunOriginAPIKey:
		p, refusal := s.runningPerson(ctx, origin)
		// A key with no tenant may act only in the tenant its start admitted.
		admitted := origin.Tenant
		if admitted == "" {
			admitted = tenantID
		}
		return runStart{origin: runOriginPerson, person: p, tenant: admitted, permission: origin.Permission}, refusal
	case business.RunOriginGrant:
		return runStart{origin: runOriginGrant, grantTenant: origin.Tenant, grantID: origin.ID, tenant: tenantID}, nil
	}
	trig, refusal := s.runningTrigger(ctx, origin)
	return runStart{origin: runOriginTrigger, trig: trig}, refusal
}

// runningPerson is the principal of a running run's person or API key origin, read
// fresh: the account (deleted or disabled refuses) or the key record (deleted or
// expired refuses).
func (s *Server) runningPerson(ctx context.Context, origin business.RunOrigin) (*Principal, *trigger.FireRefusal) {
	if origin.Kind == business.RunOriginAPIKey {
		key, err := s.apiKeyByIDFresh(ctx, origin.ID)
		switch {
		case err != nil:
			return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
		case key == nil:
			return nil, fireRefused(runReasonKeyRevoked)
		}
		return apiKeyPrincipal(key), nil
	}
	acct, err := s.loadAccountByIDFresh(ctx, origin.ID)
	switch {
	case err != nil:
		return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
	case acct == nil:
		return nil, fireRefused(runReasonPersonDeleted)
	case acct.Disabled || disabledSince(acct.LastDisabledAt, origin.StartedAt):
		return nil, fireRefused(runReasonPersonDisabled)
	}
	rootAgent := rootAgentSession(acct)
	perms, admin := accountPrincipalBreadth(acct, rootAgent)
	return &Principal{ID: acct.ID, AccountBound: true, TenantID: acct.TenantID, Permissions: perms,
		ImplicitAdmin: admin, RootAgent: rootAgent}, nil
}

// runningTrigger is the trigger of a running run's trigger origin as stored now. A
// trigger that is gone, has moved tenant or is owned by someone other than the owner
// it fired for is no longer the origin of the run.
func (s *Server) runningTrigger(ctx context.Context, origin business.RunOrigin) (*trigger.Trigger, *trigger.FireRefusal) {
	s.mu.RLock()
	h := s.workflowHandler
	s.mu.RUnlock()
	var loader trigger.FireLoader
	if h != nil {
		loader, _ = h.triggerManager.(trigger.FireLoader)
	}
	if loader == nil {
		return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	trig, err := loader.LoadTriggerForFire(ctx, origin.ID)
	switch {
	case errors.Is(err, trigger.ErrTriggerGone) || err == nil && (trig == nil || trig.TenantID != origin.Tenant):
		return nil, fireRefused(runReasonTriggerDeleted)
	case err != nil:
		return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	if refusal := triggerGenerationRefusal(trig, origin); refusal != nil {
		return nil, refusal
	}
	return trig, nil
}

// triggerGenerationRefusal refuses a trigger that is no longer the set-up that started
// the run: owned by someone else, set up again since (AuthorizedAt differs: a claim,
// an updated set-up, a delete and re-create under the same id), or made inactive at or
// after the run started, even when enabled again since.
func triggerGenerationRefusal(trig *trigger.Trigger, origin business.RunOrigin) *trigger.FireRefusal {
	switch {
	case trig.Owner != origin.Owner:
		return fireRefused(runReasonTriggerReclaimed)
	case !trig.AuthorizedAt.Equal(origin.AuthorizedAt):
		return fireRefused(runReasonTriggerSetUpAgain)
	case disabledSince(trig.LastDisabledAt, origin.StartedAt):
		return fireRefused(trigger.FireReasonTriggerNotActive)
	}
	return nil
}

// unboundMayTriggerIn is personMayTriggerIn's reach rule for a principal without an
// account: its own tenant's subtree, below the root tenant only under a crossing, and for
// one without a tenant only admitted.
func (s *Server) unboundMayTriggerIn(ctx context.Context, p *Principal, tenantID, admitted string) (bool, error) {
	switch p.TenantID {
	case "":
		return tenantID == admitted, nil
	case tenantID:
		return true, nil
	}
	root := s.rootTenantID(ctx)
	if root == "" {
		return false, errRootTenantUnresolved
	}
	if p.TenantID == root {
		return s.authorizeRootScopedTenantAccess(ctx, p.ID, tenantID) == tenantAuthAllowed, nil
	}
	return s.tenantSubtreeContains(ctx, p.TenantID, tenantID), nil
}

// runStartContent checks the content and records it on plan: a trigger's pinned version
// (triggerContent); the version a person or grant start names (namedContentRefusal); the
// workflows the version calls (boundCallsRefusal: a run calls each workflow at the
// version its publication binds); under a grant (a grant start, or a trigger under grant
// authority) the version must be approved for automation in every target, the way the
// grant workflow route evaluates it, with the content's owner tenant as the owner of the
// version. The versions it calls need no approval of their own: they need only verify.
func (s *Server) runStartContent(ctx context.Context, start runStart, plan *runStartPlan) *trigger.FireRefusal {
	vw, owner := start.content.vw, start.content.owner
	var refusal *trigger.FireRefusal
	if start.origin == runOriginTrigger {
		vw, owner, refusal = s.triggerContent(ctx, start.trig)
	} else {
		refusal = s.namedContentRefusal(ctx, start, plan)
	}
	if refusal == nil {
		refusal = s.boundCallsRefusal(ctx, vw, owner)
	}
	if refusal == nil && start.actsUnderGrant(plan) {
		refusal = s.approvedForAutomation(ctx, start.env, plan, vw, owner)
	}
	if refusal != nil {
		return refusal
	}
	plan.version, plan.versionOwner = vw, owner
	return nil
}

// unboundCallsRefusal refuses, with calls_other_workflows, a start that runs only its
// version (runsOnlyItsVersion) of a version that calls other workflows its Publication
// does not bind (callsUnbound: a draft, or a version published before a publication bound
// the workflows it calls; publishing it again binds them). Without a Publication that
// binds them, a called workflow would resolve at the latest version of its name, which
// no pin or approval covers. A person's own run (an unpinned version of the person's own
// or an inherited library, and each target of a fan-out of it) is not refused here: the
// engine checks each version an unpublished one calls when it loads
// (workflow.NewComposedWorkflowCheck). The refusal carries the state that names the
// called workflows to publish first (workflow.UnboundCallsState, in owner).
func (s *Server) unboundCallsRefusal(ctx context.Context, start runStart, plan *runStartPlan, vw *workflow.VersionedWorkflow, owner string) *trigger.FireRefusal {
	switch {
	case !start.runsOnlyItsVersion(plan):
		return nil
	case vw == nil:
		return fireRefused(trigger.FireReasonAuthorizationUnavailable)
	case callsUnbound(vw):
		refusal := fireRefused(trigger.FireReasonCallsOtherWorkflows)
		refusal.Publication = workflow.UnboundCallsState(ctx, owner, vw, s.publicationLookup())
		return refusal
	}
	return nil
}

// publicationLookup is the lookup the start check reads called versions with: the
// workflow handler's config store and VerifyWorkflowPublication. Its ConfigStore is nil
// while no workflow handler is wired.
func (s *Server) publicationLookup() workflow.WorkflowBindingLookup {
	s.mu.RLock()
	h := s.workflowHandler
	s.mu.RUnlock()
	lookup := workflow.WorkflowBindingLookup{Verify: s.VerifyWorkflowPublication}
	if h != nil {
		lookup.ConfigStore = h.configStore
	}
	return lookup
}

// notVerifiedRefusal is the version_not_verified refusal of vw, held by owner, whose
// Publication or a version it binds failed with err: it carries the state that says why
// (workflow.DescribePublicationFailure). A check that could not be made is
// authorization_unavailable: nothing was found wrong with the version.
func (s *Server) notVerifiedRefusal(ctx context.Context, vw *workflow.VersionedWorkflow, owner string, err error) *trigger.FireRefusal {
	if errors.Is(err, workflow.ErrPublicationCheckUnavailable) || errors.Is(err, workflow.ErrBoundWorkflowsUnavailable) {
		return fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	refusal := fireRefused(trigger.FireReasonVersionNotVerified)
	refusal.Publication = workflow.DescribePublicationFailure(ctx, owner, vw, s.publicationLookup(), err)
	return refusal
}

// boundCallsRefusal refuses, with version_not_verified, a start of a version whose
// Publication binds the workflows it calls when a bound version does not hold
// (workflow.VerifyBoundWorkflows, in owner, the tenant that holds vw and in which its
// calls resolve): each bound version, at every depth, must be stored in owner, be the
// bound content, and carry a Publication that verifies now (revocation included). Every
// start is held to it, a person's included: the engine runs each call at its bound
// version. A check that could not be made (workflow.ErrBoundWorkflowsUnavailable) is
// authorization_unavailable, never version_not_verified. A
// version whose Publication binds nothing is not checked here.
func (s *Server) boundCallsRefusal(ctx context.Context, vw *workflow.VersionedWorkflow, owner string) *trigger.FireRefusal {
	if vw == nil || !bindsCalls(vw) {
		return nil
	}
	s.mu.RLock()
	h := s.workflowHandler
	s.mu.RUnlock()
	if h == nil || h.configStore == nil {
		return fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	err := workflow.VerifyBoundWorkflows(ctx, owner, vw, workflow.WorkflowBindingLookup{
		ConfigStore: h.configStore, Verify: s.VerifyWorkflowPublication})
	if err == nil {
		return nil
	}
	s.logger.Warn("Run start: a workflow the version calls does not hold at its bound version",
		"workflow", logging.SanitizeLogValue(vw.Name), "error", logging.SanitizeLogValue(err.Error()))
	return s.notVerifiedRefusal(ctx, vw, owner, err)
}

// namedContentRefusal checks the content a person or grant start names: a start that
// runs only its version must bind what it calls (unboundCallsRefusal); a pinned version
// (a share record's) must carry a Publication of the pinned hash that verifies now; a
// version a trigger's run names through the relay (automatic) must be published now
// (automaticPublicationRefusal); and a person's unpinned version must pass
// personPublicationRefusal.
func (s *Server) namedContentRefusal(ctx context.Context, start runStart, plan *runStartPlan) *trigger.FireRefusal {
	content := start.content
	vw, owner := content.vw, content.owner
	if refusal := s.unboundCallsRefusal(ctx, start, plan, vw, owner); refusal != nil {
		return refusal
	}
	switch {
	case content.pinnedHash != "":
		if vw.Publication == nil || vw.Publication.ContentHash != content.pinnedHash {
			return fireRefused(trigger.FireReasonVersionNotVerified)
		}
		hash, err := s.publishedContentHash(ctx, owner, vw)
		if errors.Is(err, errPinnedVersionUnreadable) {
			return fireRefused(trigger.FireReasonAuthorizationUnavailable)
		}
		if err != nil || hash != content.pinnedHash {
			return fireRefused(trigger.FireReasonVersionNotVerified)
		}
	case start.automatic:
		return s.automaticPublicationRefusal(ctx, vw, owner)
	case start.origin == runOriginPerson:
		return s.personPublicationRefusal(ctx, vw, owner)
	}
	return nil
}

// automaticPublicationRefusal refuses, with version_not_verified, a start a trigger's run
// asks through the relay (automatic) of a version that is not published now, as the
// trigger's own pinned version would be refused (loadPublishedVersion): a script's
// one-step workflow must be exactly what its script version builds in owner, with a
// person's tapped publish of that script version standing (verifiedScriptRunVersion); any
// other version must carry a Publication that verifies now in owner. A publication state
// that cannot be decided is authorization_unavailable.
func (s *Server) automaticPublicationRefusal(ctx context.Context, vw *workflow.VersionedWorkflow, owner string) *trigger.FireRefusal {
	switch {
	case vw == nil:
		return fireRefused(trigger.FireReasonVersionNotVerified)
	case workflow.IsScriptRunName(vw.Name):
		_, _, err := s.verifiedScriptRunVersion(ctx, owner, vw)
		return scriptRunPublicationRefusal(err)
	case vw.Publication == nil:
		return fireRefused(trigger.FireReasonVersionNotVerified)
	}
	return s.personPublicationRefusal(ctx, vw, owner)
}

// scriptRunPublicationRefusal is the refusal of verifiedScriptRunVersion's err: none for
// nil, authorization_unavailable when the publication could not be read, else
// version_not_verified.
func scriptRunPublicationRefusal(err error) *trigger.FireRefusal {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errScriptRunUnavailable):
		return fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	return fireRefused(trigger.FireReasonVersionNotVerified)
}

// personPublicationRefusal refuses a person's start of vw, held by owner, when vw carries
// a Publication that does not verify now (Server.VerifyWorkflowPublication): verified
// means one thing for a person's, a trigger's and a grant's start, so a version whose publication an administrator's
// revocation of what its signer set up reached, whose signing passkey was removed or is no
// longer permitted, or whose content changed is refused also when it has no script step.
// A version with no Publication (an unpublished version a person runs with their own
// tap) is not refused here; the engine refuses its script steps.
func (s *Server) personPublicationRefusal(ctx context.Context, vw *workflow.VersionedWorkflow, owner string) *trigger.FireRefusal {
	if vw == nil || vw.Publication == nil {
		return nil
	}
	if err := s.VerifyWorkflowPublication(ctx, owner, vw); err != nil {
		s.logger.Warn("Run start: the version's publication does not verify",
			"workflow", logging.SanitizeLogValue(vw.Name), "error", logging.SanitizeLogValue(err.Error()))
		return s.notVerifiedRefusal(ctx, vw, owner, err)
	}
	return nil
}

// approvedForAutomation requires vw approved for automation now in each target, as
// ContentApprovalEvaluator.EvaluateWorkflow decides it with owner as the owner of the
// version, and records the last decision on plan.
func (s *Server) approvedForAutomation(ctx context.Context, env *automationWorkflowEnv, plan *runStartPlan, vw *workflow.VersionedWorkflow, owner string) *trigger.FireRefusal {
	if env == nil {
		var err error
		if env, err = s.automationWorkflowEnv(); err != nil {
			return fireRefused(trigger.FireReasonAuthorizationUnavailable)
		}
	}
	for _, target := range plan.targets {
		d, err := env.evaluator.EvaluateWorkflow(ctx, target, vw, owner)
		plan.approval = d
		if err != nil {
			s.logger.Warn("Run start: approval evaluation failed", "error", logging.SanitizeLogValue(err.Error()))
			return fireRefused(trigger.FireReasonAuthorizationUnavailable)
		}
		if d.State != ContentDecisionApproved {
			return fireRefused(trigger.FireReasonVersionNotApproved)
		}
	}
	return nil
}

// AuthorizeTriggerFire implements trigger.FireAuthorizer through authorizeRunStart: the
// trigger is the origin, and for a run now (trigger.IsRunNow) the person the context
// names is its caller. The trigger and the owner's account are the ones stored now: the
// caller (trigger.Firer) re-reads the trigger, and the account is read from the durable
// store, never from this node's cache. Under grant authority every target runs as a
// restricted grant run bound to the grant (grantFireStarter).
func (s *Server) AuthorizeTriggerFire(ctx context.Context, trig *trigger.Trigger) (*trigger.FirePlan, *trigger.FireRefusal) {
	// The fire's runs start when this check begins (Epic #6900): a disable that lands
	// between the check and a run's start then still ends that run.
	checkedAt := time.Now().UTC()
	start := runStart{origin: runOriginTrigger, trig: trig}
	if trigger.IsRunNow(ctx) {
		start.person, _ = ctx.Value(principalContextKey).(*Principal)
	}
	rp, refusal := s.authorizeRunStart(ctx, start)
	if rp == nil {
		return nil, refusal
	}
	plan := &trigger.FirePlan{OwnerTenant: trig.TenantID, Targets: rp.targets, Dropped: rp.dropped}
	if refusal != nil {
		return plan, refusal
	}
	plan.Version = rp.version
	if rp.versionOwner != "" {
		// A script-run workflow runs from the library that holds its script, which may
		// be an ancestor's: it is the version's owner, not the trigger's tenant.
		plan.OwnerTenant = rp.versionOwner
	}
	plan.RunNowBy = runNowByOrigin(start.person, trig)
	plan.CheckedAt = checkedAt
	if rp.grant != nil {
		plan.Starter = &grantFireStarter{s: s, engine: s.workflowEngineOrNil(), grant: rp.grant, trig: trig, version: rp.version,
			versionOwner: plan.OwnerTenant, firedAt: checkedAt, runNowBy: plan.RunNowBy}
	}
	return plan, nil
}

// runNowByOrigin is the origin of the person (or API key) who ran trig now when that
// is not its owner, recorded on each run's origin so the run stays live only while
// that person does too; nil for a fire or the owner's run now. A caller with no
// account or key record to re-check is recorded as an origin that is not known, so
// the run fails closed: its relay is refused and its next step does not run.
func runNowByOrigin(p *Principal, trig *trigger.Trigger) *business.RunOrigin {
	if p == nil || p.ID == trig.Owner && p.ID != "" {
		return nil
	}
	if o := manualRunOrigin(p, "", time.Time{}); o != nil {
		if p.Channel == AuthChannelRelay && o.By != nil {
			// RunOriginLive checks one level of By: a nested origin is not known.
			return &business.RunOrigin{Kind: business.RunOriginPerson}
		}
		return o
	}
	return &business.RunOrigin{Kind: business.RunOriginPerson}
}

// workflowEngineOrNil is the workflow engine of the wired workflow handler, or nil.
func (s *Server) workflowEngineOrNil() *workflow.Engine {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.workflowHandler == nil {
		return nil
	}
	return s.workflowHandler.engine
}

// narrowToEventTenant narrows plan to the tenant trusted ingress mapped the event to. It
// must be one of the resolved targets (in scope, available, and in the owner's or the
// grant's reach); otherwise the fire is refused with event_tenant_outside_scope.
func narrowToEventTenant(plan *runStartPlan, eventTenant string) *trigger.FireRefusal {
	for _, t := range plan.targets {
		if t == eventTenant {
			plan.targets, plan.dropped = []string{eventTenant}, nil
			return nil
		}
	}
	plan.targets, plan.dropped = nil, nil
	return fireRefused(trigger.FireReasonEventTenantOutsideScope)
}

// readGrant reads the grant grantID of grantTenant fresh from the grant store. No store or
// a read error refuses without a stop; a revoked or expired grant refuses with a stop (a
// trigger bound to it is stopped); a missing grant record refuses and stops only when
// last (a trigger's last fire; nil for a grant start) shows it missing for
// ownerMissingStopAfter.
func (s *Server) readGrant(ctx context.Context, grantTenant, grantID string, last *trigger.FireRecord) (*AutomationGrant, *trigger.FireRefusal) {
	store := s.grantStoreOrNil()
	if store == nil || grantTenant == "" || grantID == "" {
		return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	grant, err := store.Get(ctx, grantTenant, grantID)
	if refusal := grantStateRefusal(grantTenant, grantID, last, grant, err); refusal != nil {
		return nil, refusal
	}
	return grant, nil
}

// grantStateRefusal decides the grant read for grantTenant/grantID: nil when it is that
// grant and usable, else the refusal (a missing record stops only after
// missingStopAfter).
func grantStateRefusal(grantTenant, grantID string, last *trigger.FireRecord, grant *AutomationGrant, err error) *trigger.FireRefusal {
	switch {
	case errors.Is(err, ErrGrantNotFound):
		return &trigger.FireRefusal{Reason: trigger.FireReasonGrantUnavailable,
			Stop: missingLongEnough(last, trigger.FireReasonGrantUnavailable, time.Now())}
	case err != nil || grant == nil:
		return fireRefused(trigger.FireReasonAuthorizationUnavailable)
	case grant.ID != grantID || grant.TenantID != grantTenant:
		// The record read is not the grant named.
		return fireRefused(trigger.FireReasonGrantUnavailable)
	case grant.Revoked():
		return &trigger.FireRefusal{Reason: trigger.FireReasonGrantRevoked, Stop: true}
	case grant.ExpiredAt(time.Now()):
		return &trigger.FireRefusal{Reason: trigger.FireReasonGrantExpired, Stop: true}
	}
	return nil
}

// fireStateRefusal checks what the trigger itself records: active, owned, pinned. A
// scope or authority this slice does not run fails closed.
func fireStateRefusal(trig *trigger.Trigger) *trigger.FireRefusal {
	switch {
	case trig.Status != trigger.TriggerStatusActive:
		return fireRefused(trigger.FireReasonTriggerNotActive)
	case trig.Owner == "":
		return fireRefused(trigger.FireReasonOwnerUnknown)
	case trig.WorkflowVersion == "" || trig.WorkflowHash == "":
		// No pinned version, or one whose content was never pinned by a set-up check.
		return fireRefused(trigger.FireReasonNoPinnedVersion)
	case trig.EffectiveAuthorityKind() != trigger.AuthorityOwner && trig.EffectiveAuthorityKind() != trigger.AuthorityGrant:
		// An authority kind this release does not know is not run.
		return fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	return nil
}

// ownerMissingStopAfter is how long an owner's account record must have been missing,
// fire after fire, before a fire stops the trigger. A stop needs a person to undo it, and
// some secret stores skip records they cannot read while listing, so an outage can look
// like a deleted account for one read; a refusal costs one run, a stop costs every run
// until someone claims or enables the trigger.
const ownerMissingStopAfter = 5 * time.Minute

// fireOwner reads the owner's account fresh from the durable store. A store that is not
// wired or a read error refuses without stopping. A disabled account is not a reason: the
// person stays the owner and the trigger keeps running until an administrator revokes
// what they set up (trigger.StopReasonOwnerAccessRevoked). With no account record the
// owner is decided on the deleted-account record (deletedFireOwner).
func (s *Server) fireOwner(ctx context.Context, trig *trigger.Trigger) (*account, *trigger.FireRefusal) {
	ownerID := trig.Owner
	acct, err := s.loadAccountByIDFresh(ctx, ownerID)
	if err != nil {
		s.logger.Warn("Trigger fire: owner account lookup failed",
			"owner", logging.RedactedID(ownerID), "error", logging.SanitizeLogValue(err.Error()))
		return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	if acct == nil {
		return s.deletedFireOwner(ctx, trig)
	}
	return acct, nil
}

// deletedFireOwner decides a trigger whose owner's account record is gone (Epic #6490).
// A deleted owner who was not root-bound (not root-scope, not of the root tenant, so
// not a root agent either) stays the owner: the trigger runs on the deleted-account
// record's view (deletedAccountByID), whose reach is decided as a live owner's. An owner
// who cannot be shown not to have been root-bound (a root-bound record, or no record: a
// delete by a release that kept none, or a record lost) runs only a trigger of the root
// tenant, read as an owner of the root tenant (it reaches nothing below it); any other
// trigger is refused with owner_deleted and stopped once the owner has been missing for
// ownerMissingStopAfter. A deleted-account read that fails or a root tenant that cannot
// be resolved refuses without stopping (authorization_unavailable).
func (s *Server) deletedFireOwner(ctx context.Context, trig *trigger.Trigger) (*account, *trigger.FireRefusal) {
	gone, err := s.deletedAccountByID(ctx, trig.Owner)
	if err != nil {
		s.logger.Warn("Trigger fire: deleted owner lookup failed",
			"owner", logging.RedactedID(trig.Owner), "error", logging.SanitizeLogValue(err.Error()))
		return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	root := s.rootTenantID(ctx)
	switch {
	case root == "":
		return nil, fireRefused(trigger.FireReasonAuthorizationUnavailable)
	case gone != nil && !gone.RootScope && gone.TenantID != root:
		return gone, nil
	case trig.TenantID != root:
		return nil, &trigger.FireRefusal{Reason: trigger.FireReasonOwnerDeleted,
			Stop: missingLongEnough(trig.LastFire, trigger.FireReasonOwnerDeleted, time.Now())}
	case gone != nil:
		return gone, nil
	}
	return &account{ID: trig.Owner, TenantID: root, Disabled: true, storedDisabled: true}, nil
}

// missingLongEnough reports whether last records a refusal with reason (an owner or a
// grant record missing) whose since lies at least ownerMissingStopAfter before now.
func missingLongEnough(last *trigger.FireRecord, reason string, now time.Time) bool {
	return last != nil && last.Outcome == trigger.FireOutcomeRefused && last.Reason == reason &&
		!last.Since.IsZero() && now.Sub(last.Since) >= ownerMissingStopAfter
}

// noTargetReason is the refusal of a start that kept no target. A start with no
// candidate tenant at all (a clients scope whose tenant has no active client) refuses
// with no_target. A person or grant start has one run tenant: its drop reason. A trigger
// refuses with owner_lost_access when every tenant was dropped for it, else no_target.
func noTargetReason(origin runOrigin, dropped []trigger.FireDroppedTenant) string {
	if len(dropped) == 0 {
		return trigger.FireReasonNoTarget
	}
	if origin != runOriginTrigger {
		return dropped[0].Reason
	}
	for _, d := range dropped {
		if d.Reason != trigger.FireReasonOwnerLostAccess {
			return trigger.FireReasonNoTarget
		}
	}
	return trigger.FireReasonOwnerLostAccess
}

// scopeTargetCandidates is the scope part of a trigger's start: the tenants the
// trigger's scope names, read now, cut to the first workflow.MaxRunFanoutTargets, and the
// ones dropped before any per-tenant decision (an inactive client, over_limit). A scope
// that may not run or cannot be listed refuses (authorization_unavailable). The tenant
// set never comes from the event payload, the trigger's variables or workflow inputs.
func (s *Server) scopeTargetCandidates(ctx context.Context, acct *account, trig *trigger.Trigger) ([]string, []trigger.FireDroppedTenant, *trigger.FireRefusal) {
	unavailable := fireRefused(trigger.FireReasonAuthorizationUnavailable)
	if trig.EffectiveScopeMode() != trigger.ScopeModeOwn && !s.wideScopeAllowed(ctx, acct, trig) {
		return nil, nil, unavailable
	}
	candidates, dropped, err := s.scopeCandidates(ctx, trig)
	if err != nil {
		return nil, nil, unavailable
	}
	if len(candidates) > workflow.MaxRunFanoutTargets {
		for _, c := range candidates[workflow.MaxRunFanoutTargets:] {
			dropped = append(dropped, trigger.FireDroppedTenant{Tenant: c, Reason: trigger.FireReasonOverLimit})
		}
		candidates = candidates[:workflow.MaxRunFanoutTargets]
	}
	return candidates, dropped, nil
}

// wideScopeAllowed reports whether a scope beyond the trigger's own tenant may run: not
// for a root-scope owner, an owner whose account lives in the root tenant, or a trigger
// of the root tenant (a run set never spans MSPs), and not when the root tenant cannot
// be resolved.
func (s *Server) wideScopeAllowed(ctx context.Context, acct *account, trig *trigger.Trigger) bool {
	root := s.rootTenantID(ctx)
	return root != "" && !acct.RootScope && acct.TenantID != root && trig.TenantID != root
}

// fireTargetDecision decides one candidate tenant: "" to run it, else the drop reason.
// An error means the decision could not be made.
func (s *Server) fireTargetDecision(ctx context.Context, acct *account, grant *AutomationGrant, triggerTenant, id string) (string, error) {
	if s.tenantManager == nil {
		return "", errors.New("tenant manager is not wired")
	}
	if reason, err := s.fireTenantState(ctx, triggerTenant, id); err != nil || reason != "" {
		return reason, err
	}
	if grant != nil {
		return s.grantReachDecision(ctx, grant, id)
	}
	held, err := s.ownerReachAllows(ctx, acct, id)
	if err != nil {
		return "", err
	}
	if !held {
		return trigger.FireReasonOwnerLostAccess, nil
	}
	return "", nil
}

// grantReachDecision decides a target under grant authority: the grant's reach (its
// tenant's subtree) takes the place of the owner's workflow:execute. A target outside it
// is dropped (outside_grant_reach); an ancestry read error is returned.
func (s *Server) grantReachDecision(ctx context.Context, grant *AutomationGrant, id string) (string, error) {
	if id == grant.TenantID {
		return "", nil
	}
	inside, err := s.tenantManager.IsTenantAncestor(ctx, grant.TenantID, id)
	if err != nil {
		return "", err
	}
	if !inside {
		return trigger.FireReasonOutsideGrantReach, nil
	}
	return "", nil
}

// fireTenantState decides whether candidate id may be a target as a tenant: "" when it
// exists, is active and lies in triggerTenant's subtree, tenant_unavailable when it is
// positively gone, not active or outside. A read error of the tenant tree is returned and
// refuses the whole fire; it is never a drop.
func (s *Server) fireTenantState(ctx context.Context, triggerTenant, id string) (string, error) {
	data, err := s.tenantManager.GetTenant(ctx, id)
	switch {
	case errors.Is(err, tenant.ErrTenantNotFound) || (err == nil && data == nil):
		return trigger.FireReasonTenantUnavailable, nil
	case err != nil:
		return "", err
	case data.Status != business.TenantStatusActive:
		return trigger.FireReasonTenantUnavailable, nil
	case id == triggerTenant:
		return "", nil
	}
	inside, err := s.tenantManager.IsTenantAncestor(ctx, triggerTenant, id)
	if err != nil || inside {
		return "", err
	}
	return trigger.FireReasonTenantUnavailable, nil
}

// scopeCandidates is the tenants a scope names: the trigger's tenant for own, the stored
// list for tenants and the active direct children of the trigger's tenant, read now, for
// clients, whose inactive children are returned as dropped (tenant_unavailable). Any
// other mode (a stored value this release does not know) is an error.
func (s *Server) scopeCandidates(ctx context.Context, t *trigger.Trigger) ([]string, []trigger.FireDroppedTenant, error) {
	switch t.EffectiveScopeMode() {
	case trigger.ScopeModeOwn:
		return []string{t.TenantID}, nil, nil
	case trigger.ScopeModeTenants:
		return append([]string(nil), t.Scope.Tenants...), nil, nil
	case trigger.ScopeModeClients:
		active, inactive, err := s.directChildren(ctx, t.TenantID)
		var dropped []trigger.FireDroppedTenant
		for _, id := range inactive {
			dropped = append(dropped, trigger.FireDroppedTenant{Tenant: id, Reason: trigger.FireReasonTenantUnavailable})
		}
		return active, dropped, err
	}
	return nil, nil, errUnknownScopeMode
}

// errUnknownScopeMode is a stored scope mode this release does not run.
var errUnknownScopeMode = errors.New("unknown trigger scope mode")

// ownerMayRunIn reports whether acct may set up a trigger run in tenantID: the set-up
// check applies it (a person sets up only with their current access). It is
// accountHoldsPermissionIn for workflow:execute plus the root-tenant rule
// (ownerReachAllows). Publish does not apply this rule. A root tenant that cannot be
// resolved is errRootTenantUnresolved. The fire-time check applies ownerReachAllows only.
func (s *Server) ownerMayRunIn(ctx context.Context, acct *account, tenantID string) (bool, error) {
	return s.accountMayActIn(ctx, acct, triggerSetupPermission, tenantID)
}

// accountMayActIn is ownerMayRunIn for any permission: enabled, the root-tenant rule
// (ownerReachAllows) and the permission in tenantID.
func (s *Server) accountMayActIn(ctx context.Context, acct *account, permission, tenantID string) (bool, error) {
	if acct == nil || acct.Disabled {
		return false, nil
	}
	if ok, err := s.ownerReachAllows(ctx, acct, tenantID); err != nil || !ok {
		return false, err
	}
	return s.accountHoldsPermissionIn(ctx, acct, permission, tenantID), nil
}

// ownerReachAllows is the owner test a trigger's fire and its running runs apply in
// tenantID, and the part of the set-up test (accountMayActIn) that is not the person's
// current access: a root agent session account never owns a run, and an account that is
// root-scope or lives in the root tenant holds no standing reach below the root tenant,
// so for any other tenant it needs an active ADR-025 crossing (rootScopeReach). The
// account's disabled state and its permissions are not decided here: a person's access
// change leaves their triggers running. A root tenant that cannot be resolved is
// errRootTenantUnresolved.
func (s *Server) ownerReachAllows(ctx context.Context, acct *account, tenantID string) (bool, error) {
	switch {
	case acct == nil || rootAgentSession(acct):
		return false, nil
	case acct.RootScope:
		return s.rootScopeReach(ctx, acct, tenantID), nil
	}
	root := s.rootTenantID(ctx)
	if root == "" {
		return false, errRootTenantUnresolved
	}
	if acct.TenantID == root && tenantID != root {
		return s.authorizeRootScopedTenantAccess(ctx, acct.ID, tenantID) == tenantAuthAllowed, nil
	}
	return true, nil
}

// triggerContent loads and verifies the trigger's pinned version from the trigger's
// tenant: it exists, its Publication verifies now and its content hash is the one pinned
// at set-up. It returns the version and the tenant that owns it (the trigger's tenant,
// or for a script-run workflow the tenant whose library holds the script).
func (s *Server) triggerContent(ctx context.Context, trig *trigger.Trigger) (*workflow.VersionedWorkflow, string, *trigger.FireRefusal) {
	s.mu.RLock()
	h := s.workflowHandler
	s.mu.RUnlock()
	if h == nil || h.configStore == nil {
		return nil, "", fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	vw, hash, owner, err := s.loadPublishedVersion(ctx, h.configStore, trig.TenantID, trig.WorkflowName, trig.WorkflowVersion)
	if err == nil && hash == trig.WorkflowHash {
		return vw, owner, nil
	}
	refusal := s.pinnedVersionRefusal(trig, err)
	switch refusal.Reason {
	case trigger.FireReasonVersionNotVerified, trigger.FireReasonCallsOtherWorkflows:
		if state := s.pinnedPublicationState(ctx, trig, s.publicationLookup()); state != nil && !state.Verifies {
			refusal.Publication = state
		}
	}
	return nil, "", refusal
}

// pinnedVersionRefusal is the refusal of a fire of trig for err, of loadPublishedVersion.
// Without an err the version was changed in place since it was pinned (and published
// again): it is not the content the owner pinned, so it is version_not_verified.
func (s *Server) pinnedVersionRefusal(trig *trigger.Trigger, err error) *trigger.FireRefusal {
	switch {
	case err == nil, errors.Is(err, errPinnedVersionNotVerified):
		return fireRefused(trigger.FireReasonVersionNotVerified)
	case errors.Is(err, errPinnedVersionCallsUnbound):
		return fireRefused(trigger.FireReasonCallsOtherWorkflows)
	case errors.Is(err, errPinnedVersionUnreadable):
		s.logger.Error("Trigger fire: the pinned workflow version could not be read",
			"trigger_id", logging.SanitizeLogValue(trig.ID), "error", logging.SanitizeLogValue(err.Error()))
		return fireRefused(trigger.FireReasonAuthorizationUnavailable)
	}
	return fireRefused(trigger.FireReasonVersionNotFound)
}

// pinnedVersionFor is the trigger.PinnedVersionFunc: for one list or get answer, why a
// fire finds no version to run for a trigger (version_not_found), or else the trigger's
// pinnedPublicationState, with a verifier remembered for that answer (memoVerifier). The
// state names the called workflows; the answer's triggerNamesWorkflows decides whether the
// caller sees them. For a version that cannot be read now it says nothing.
func (s *Server) pinnedVersionFor(ctx context.Context) func(*trigger.Trigger) trigger.PinnedVersion {
	lookup := s.publicationLookup()
	lookup.Verify = memoVerifier(lookup.Verify)
	scripts := map[string]string{} // the answer for each pinned script version seen
	return func(trig *trigger.Trigger) trigger.PinnedVersion {
		if scriptID, ok := scriptRunID(trig.WorkflowName); ok {
			key := trig.TenantID + "\x00" + scriptID + "\x00" + trig.WorkflowVersion
			clause, seen := scripts[key]
			if !seen {
				clause = s.scriptNotFound(ctx, trig.TenantID, scriptID, trig.WorkflowVersion)
				scripts[key] = clause
			}
			return trigger.PinnedVersion{NotFound: clause}
		}
		vw, err := readPinnedVersion(ctx, lookup.ConfigStore, trig.TenantID, trig.WorkflowName, trig.WorkflowVersion)
		switch {
		case errors.Is(err, errPinnedVersionNotFound):
			return trigger.PinnedVersion{NotFound: notFoundClause("workflow", trig.WorkflowName, trig.WorkflowVersion)}
		case err != nil:
			return trigger.PinnedVersion{}
		}
		return trigger.PinnedVersion{Publication: s.storedPublicationState(ctx, trig, vw, lookup)}
	}
}

// notFoundClause is the trigger.PinnedVersion.NotFound of version of the workflow or script
// (kind) name, which is not stored.
func notFoundClause(kind, name, version string) string {
	return fmt.Sprintf("version %s of %s %s was not found, so no run starts; set the trigger to a version that exists, or delete the trigger",
		version, kind, name)
}

// scriptNotFound is the trigger.PinnedVersion.NotFound of a trigger of tenantID pinned to
// the one-step workflow of scriptID at version, decided as loadScriptRunVersion does.
// Whether the version is published is not read.
func (s *Server) scriptNotFound(ctx context.Context, tenantID, scriptID, version string) string {
	if !isExactScriptVersion(version) {
		return notFoundClause("script", scriptID, version)
	}
	vs, owner, err := s.resolveRunScript(ctx, workflowRunScope{tenant: tenantID, ceiling: tenantID}, scriptID, version)
	if err == nil {
		_, err = buildScriptRunContent(vs, owner)
	}
	return scriptNotFoundClause(err, scriptID, version)
}

// scriptNotFoundClause says why a trigger finds no version of scriptID to run when err, of
// deriveScriptRun, means that: its tenant's library chain does not hold the version, two
// libraries of the chain hold the script id, or the version cannot run as a workflow. It is
// empty for any other err and for none.
func scriptNotFoundClause(err error, scriptID, version string) string {
	var ambiguous *workflow.AmbiguousWorkflowError
	switch {
	case errors.Is(err, errScriptRunNotFound):
		return notFoundClause("script", scriptID, version)
	case errors.Is(err, errScriptRunNotRunnable):
		return fmt.Sprintf("version %s of script %s cannot run as a workflow, so no run starts; set the trigger to a version that can, or delete the trigger",
			version, scriptID)
	case errors.As(err, &ambiguous):
		return fmt.Sprintf("more than one script library that the trigger's tenant uses holds script %s, so no run starts; remove or rename all but one of them, or delete the trigger",
			scriptID)
	}
	return ""
}

// pinnedPublicationState is the publication state of trig's pinned version, held by
// trig's tenant, as a fire finds it (triggerContent, then boundCallsRefusal): nil for a
// trigger with no pinned version, pinned to a script's one-step workflow (it calls no
// workflow and has no Publication of its own) or to a version that is not stored or
// cannot be read; for a version that calls workflows its Publication does not bind,
// workflow.UnboundCallsState; for one with no Publication, not_published; else
// workflow.PublicationStateOf, and pinned_content_changed when that verifies but the
// version is not the content trig pinned. The state of the version is kept in the
// handler's publicationStates (workflow.KeptPublicationState): it is for display and for the detail a refusal adds,
// never for the decision, which the fire's own check makes.
func (s *Server) pinnedPublicationState(ctx context.Context, trig *trigger.Trigger, lookup workflow.WorkflowBindingLookup) *workflow.PublicationState {
	if trig == nil || trig.WorkflowVersion == "" {
		return nil
	}
	if _, ok := scriptRunID(trig.WorkflowName); ok {
		return nil
	}
	vw, err := readPinnedVersion(ctx, lookup.ConfigStore, trig.TenantID, trig.WorkflowName, trig.WorkflowVersion)
	if err != nil {
		return nil
	}
	return s.storedPublicationState(ctx, trig, vw, lookup)
}

// storedPublicationState is pinnedPublicationState for vw, trig's pinned version as read
// from the store of trig's tenant.
func (s *Server) storedPublicationState(ctx context.Context, trig *trigger.Trigger, vw *workflow.VersionedWorkflow, lookup workflow.WorkflowBindingLookup) *workflow.PublicationState {
	s.mu.RLock()
	h := s.workflowHandler
	s.mu.RUnlock()
	var states *cache.Cache
	if h != nil {
		states = h.publicationStates
	}
	state := workflow.KeptPublicationState(states, pinnedVersionStateKind, trig.TenantID, vw, func() *workflow.PublicationState {
		return pinnedVersionState(ctx, trig.TenantID, vw, lookup)
	})
	if hash, err := workflow.CanonicalWorkflowHash(vw); state.Verifies && (err != nil || hash != trig.WorkflowHash) {
		return workflow.PinnedContentChangedState()
	}
	return state
}

// pinnedVersionState is the state of vw, a trigger's pinned version held by tenantID, as
// a fire finds it: workflow.UnboundCallsState for a version that calls workflows its
// Publication does not bind, not_published for one with no Publication, else
// workflow.PublicationStateOf.
func pinnedVersionState(ctx context.Context, tenantID string, vw *workflow.VersionedWorkflow, lookup workflow.WorkflowBindingLookup) *workflow.PublicationState {
	switch {
	case callsUnbound(vw):
		return workflow.UnboundCallsState(ctx, tenantID, vw, lookup)
	case vw.Publication == nil:
		return workflow.NotPublishedState(nil)
	}
	return workflow.PublicationStateOf(ctx, tenantID, vw, lookup)
}

// AuditTriggerFire implements trigger.FireAuditor: trigger.fire under the trigger's
// tenant (fireAuditDetails), one denied trigger.fire there for each dropped tenant
// (auditDroppedTenants), and one copy under each other tenant the fire affects
// (fireCopies). The audit user is the owner when known, or the grant, with user type API
// (the run is started by a trigger, not a person); an ownerless trigger is audited as
// "system". When the affected tenants cannot all be read, the record under the trigger's
// tenant says so (affected_incomplete), the ones that were read get their copy and the
// error is returned.
func (s *Server) AuditTriggerFire(ctx context.Context, trig *trigger.Trigger, rec trigger.FireRecord, stopped bool) error {
	if s.auditManager == nil {
		return errors.New("audit manager unavailable")
	}
	without, readErr := s.tenantsWithoutRun(ctx, trig, rec, stopped)
	details, result, severity := fireAuditDetails(trig, rec, stopped)
	if rec.Outcome == trigger.FireOutcomeRefused {
		details["affected_tenants"] = joinSanitized(droppedTenantIDs(without))
	}
	if readErr != nil {
		details["affected_incomplete"] = true
	}
	if err := s.recordTriggerFireEvent(ctx, trig, trig.TenantID, result, severity, details); err != nil {
		return err
	}
	if err := s.auditDroppedTenants(ctx, trig, rec); err != nil {
		return err
	}
	for _, c := range fireCopies(trig, rec, without, stopped) {
		if err := s.recordTriggerFireEvent(ctx, trig, c.tenantID, c.result, c.severity, c.details); err != nil {
			return err
		}
	}
	return readErr
}

// tenantFireCopy is the trigger.fire copy under one tenant other than the trigger's.
type tenantFireCopy struct {
	tenantID string
	result   business.AuditResult
	severity business.AuditSeverity
	details  map[string]interface{}
}

// fireCopies is the copies of a fire: one for each target other than the trigger's own
// tenant, with that target's run, and a denied one for each tenant of without, with the
// reason it got no run and stopped: true when the fire stopped the trigger.
func fireCopies(trig *trigger.Trigger, rec trigger.FireRecord, without []trigger.FireDroppedTenant, stopped bool) []tenantFireCopy {
	copies := make([]tenantFireCopy, 0, len(rec.Runs)+len(without))
	for _, run := range rec.Runs {
		if run.Tenant != trig.TenantID {
			copies = append(copies, tenantFireCopy{run.Tenant, targetResult(run), business.AuditSeverityMedium, targetAuditDetails(trig, rec, run)})
		}
	}
	for _, w := range without {
		refused := targetAuditDetails(trig, rec, trigger.FireRun{Tenant: w.Tenant, ErrorReason: w.Reason})
		refused["outcome"] = trigger.FireOutcomeRefused
		if stopped {
			refused["stopped"] = true
		}
		copies = append(copies, tenantFireCopy{w.Tenant, business.AuditResultDenied, business.AuditSeverityHigh, refused})
	}
	return copies
}

// tenantsWithoutRun is the tenants other than the trigger's own that rec affects without
// a run of their own, each with the reason: the dropped tenants of an allowed fire, and
// for a refused fire every tenant the trigger's scope covers (coveredTenants), with its
// drop reason when rec has one, else the refusal's. A refused fire for an event affects
// only the event's tenant, unless it stopped the trigger. A tenant that is gone or has
// left the subtree of the trigger's tenant is not affected. With an error it returns the
// ones that could be read.
func (s *Server) tenantsWithoutRun(ctx context.Context, trig *trigger.Trigger, rec trigger.FireRecord, stopped bool) ([]trigger.FireDroppedTenant, error) {
	readCtx, cancel := auditReadContext(ctx)
	defer cancel()
	var ids []string
	var err error
	if rec.Outcome == trigger.FireOutcomeRefused {
		ids, err = s.coveredTenants(readCtx, trig)
	} else {
		ids, err = s.othersInSubtree(readCtx, trig.TenantID, droppedTenantIDs(rec.Dropped))
	}
	if eventTenant, ok := trigger.EventTenant(ctx); ok && !stopped {
		ids = slices.DeleteFunc(ids, func(id string) bool { return id != eventTenant })
	}
	reasons := make(map[string]string, len(rec.Dropped))
	for _, d := range rec.Dropped {
		reasons[d.Tenant] = d.Reason
	}
	out := make([]trigger.FireDroppedTenant, 0, len(ids))
	for _, id := range ids {
		out = append(out, trigger.FireDroppedTenant{Tenant: id, Reason: cmp.Or(reasons[id], rec.Reason)})
	}
	return out, err
}

// droppedTenantIDs is the tenant IDs of dropped.
func droppedTenantIDs(dropped []trigger.FireDroppedTenant) []string {
	ids := make([]string, 0, len(dropped))
	for _, d := range dropped {
		ids = append(ids, d.Tenant)
	}
	return ids
}

// targetAuditDetails is the trigger.fire copy under one tenant: the trigger, the workflow
// and version, the fan-out id, whether someone ran it now (who is in the record under the
// trigger's tenant) and that tenant's own run and outcome. It says nothing about any other
// tenant of the scope.
func targetAuditDetails(trig *trigger.Trigger, rec trigger.FireRecord, run trigger.FireRun) map[string]interface{} {
	d := map[string]interface{}{
		"trigger_id":       logging.SanitizeLogValue(trig.ID),
		"workflow_name":    logging.SanitizeLogValue(trig.WorkflowName),
		"workflow_version": logging.SanitizeLogValue(trig.WorkflowVersion),
		"outcome":          trigger.FireOutcomeStarted,
	}
	if rec.FanoutID != "" {
		d["fanout_id"] = logging.SanitizeLogValue(rec.FanoutID)
	}
	if trig.Authority != nil && trig.Authority.GrantID != "" {
		d["grant_id"] = logging.SanitizeLogValue(trig.Authority.GrantID)
	}
	if rec.RunNowBy != "" {
		d["run_now"] = true
	}
	if run.ExecutionID != "" {
		d["execution_id"] = logging.SanitizeLogValue(run.ExecutionID)
	}
	if run.ErrorReason != "" {
		d["outcome"], d["reason"] = trigger.FireOutcomeFailed, logging.SanitizeLogValue(run.ErrorReason)
	}
	if rec.ScheduleStopped {
		d["schedule_stopped"] = true
	}
	return d
}

// targetResult is the audit result of one target's run.
func targetResult(run trigger.FireRun) business.AuditResult {
	if run.ErrorReason != "" {
		return business.AuditResultFailure
	}
	return business.AuditResultSuccess
}

// fireAuditDetails is the details, result and severity of a fire's trigger.fire event under
// the trigger's tenant. A started fire is a success naming the owner, authority, version,
// targets, dropped tenants, failed targets and execution ids; a refused or failed one is
// DENIED with the reason, and stopped: true when it stopped the trigger.
func fireAuditDetails(trig *trigger.Trigger, rec trigger.FireRecord, stopped bool) (map[string]interface{}, business.AuditResult, business.AuditSeverity) {
	details := triggerAuditDetails(trig, rec.Reason)
	details["outcome"] = logging.SanitizeLogValue(rec.Outcome)
	details["targets"] = joinSanitized(rec.Targets)
	details["dropped"] = joinDropped(rec.Dropped)
	details["execution_ids"] = joinSanitized(rec.ExecutionIDs)
	details["failed_targets"] = joinSanitized(failedTargets(rec.Runs))
	if rec.RunNowBy != "" {
		// The person who asked for a run now, started or refused.
		details["run_now_by"] = logging.SanitizeLogValue(rec.RunNowBy)
	}
	if rec.FanoutID != "" {
		details["fanout_id"] = logging.SanitizeLogValue(rec.FanoutID)
	}
	if rec.Outcome == trigger.FireOutcomeStarted {
		return details, business.AuditResultSuccess, business.AuditSeverityMedium
	}
	if stopped {
		details["stopped"] = true
	}
	if rec.ScheduleStopped {
		details["schedule_stopped"] = true
	}
	return details, business.AuditResultDenied, business.AuditSeverityHigh
}

// auditDroppedTenants writes one denied trigger.fire per dropped tenant under the
// trigger's tenant, naming the tenant and the reason.
func (s *Server) auditDroppedTenants(ctx context.Context, trig *trigger.Trigger, rec trigger.FireRecord) error {
	for _, d := range rec.Dropped {
		dropped := triggerAuditDetails(trig, d.Reason)
		dropped["tenant"] = logging.SanitizeLogValue(d.Tenant)
		if rec.FanoutID != "" {
			dropped["fanout_id"] = logging.SanitizeLogValue(rec.FanoutID)
		}
		if err := s.recordTriggerFireEvent(ctx, trig, trig.TenantID, business.AuditResultDenied, business.AuditSeverityHigh, dropped); err != nil {
			return err
		}
	}
	return nil
}

// recordTriggerFireEvent writes one trigger.fire event under tenantID.
func (s *Server) recordTriggerFireEvent(ctx context.Context, trig *trigger.Trigger, tenantID string, result business.AuditResult, severity business.AuditSeverity, details map[string]interface{}) error {
	user, userType := "system", business.AuditUserTypeSystem
	switch {
	case trig.EffectiveAuthorityKind() == trigger.AuthorityGrant && trig.Authority.GrantID != "":
		// A grant-authority fire acts as the grant.
		user, userType = logging.SanitizeLogValue(trig.Authority.GrantID), business.AuditUserTypeAPI
	case trig.Owner != "":
		user, userType = logging.SanitizeLogValue(trig.Owner), business.AuditUserTypeAPI
	}
	b := audit.NewEventBuilder().
		Tenant(logging.SanitizeLogValue(tenantID)).
		Type(business.AuditEventAuthorization).
		Action(triggerFireAuditAction).
		User(user, userType).
		Resource("trigger", logging.SanitizeLogValue(trig.ID), logging.SanitizeLogValue(trig.Name)).
		Result(result).
		Severity(severity).
		Details(details).
		Detail("trigger_tenant", logging.SanitizeLogValue(trig.TenantID))
	return s.auditManager.RecordEvent(ctx, b)
}

// failedTargets lists the tenants of runs whose start failed.
func failedTargets(runs []trigger.FireRun) []string {
	var out []string
	for _, r := range runs {
		if r.ErrorReason != "" {
			out = append(out, r.Tenant)
		}
	}
	return out
}

func joinSanitized(ids []string) string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, logging.SanitizeLogValue(id))
	}
	return strings.Join(out, ",")
}

// joinDropped renders dropped tenants as "tenant=reason" pairs.
func joinDropped(dropped []trigger.FireDroppedTenant) string {
	out := make([]string, 0, len(dropped))
	for _, d := range dropped {
		out = append(out, logging.SanitizeLogValue(d.Tenant)+"="+logging.SanitizeLogValue(d.Reason))
	}
	return strings.Join(out, ",")
}

// relayGrantRef names the automation grant a run acts under.
type relayGrantRef struct{ tenant, id string }

// relayStart applies the grant rule to a start made through the steward relay (Epic
// #6900): a run that acts under automation grants (its origin is a grant, or a trigger
// bound to a grant, or a trigger run now by a run under a grant) may start only what a
// grant start may, and passes every grant that applies: each grant usable and the run
// tenants in its reach, and the content approved for automation there. A person's start
// becomes a grant start of the first grant, held to the others too; a trigger's run now
// keeps the trigger's own checks and is held to every grant of the run that asks. A
// person's start asked by a trigger's run under no grant stays a person start held to
// the rule of the trigger's run (automatic): the version it names is published, its
// Publication verifies now, and it calls other workflows only when that Publication binds
// them (a run calls each workflow at the version its publication binds). A start by a person's or a
// key's run is the start it was. The trigger and the grants are read fresh; when that
// cannot be decided the start is refused.
func (s *Server) relayStart(ctx context.Context, start runStart) (runStart, *trigger.FireRefusal) {
	p := start.person
	if p == nil || p.Channel != AuthChannelRelay || p.RunOrigin == nil || start.origin == runOriginGrant {
		return start, nil
	}
	ranNow := start.origin == runOriginTrigger
	start, refusal := s.relayGrants(ctx, start, *p.RunOrigin)
	start.automatic = start.origin == runOriginPerson && p.RunOrigin.Kind == business.RunOriginTrigger
	if refusal != nil && ranNow {
		// A refusal about the run that asks is the run-now caller's: never stored on the
		// trigger it runs now, never a stop.
		return start, &trigger.FireRefusal{Reason: refusal.Reason, Caller: true}
	}
	return start, refusal
}

// relayGrants is relayStart for a relay principal whose run has origin.
func (s *Server) relayGrants(ctx context.Context, start runStart, origin business.RunOrigin) (runStart, *trigger.FireRefusal) {
	refs, refusal := s.relayGrantAuthority(ctx, origin)
	if refusal != nil || len(refs) == 0 {
		return start, refusal
	}
	if start.origin == runOriginPerson {
		start.origin, start.grantTenant, start.grantID, start.person = runOriginGrant, refs[0].tenant, refs[0].id, nil
		refs = refs[1:]
	}
	for _, ref := range refs {
		grant, refusal := s.readGrant(ctx, ref.tenant, ref.id, nil)
		if refusal != nil {
			return start, refusal
		}
		start.alsoUnder = append(start.alsoUnder, grant)
	}
	return start, nil
}

// relayGrantAuthority is every grant the run of origin acts under, none for a run
// under no grant: a grant origin names it; a trigger origin names, for a run now by
// another run (origin.By), the grants that run acts under, so a run a grant's run
// started through a trigger stays under that grant, and then the grant its stored
// trigger is bound to.
func (s *Server) relayGrantAuthority(ctx context.Context, origin business.RunOrigin) ([]relayGrantRef, *trigger.FireRefusal) {
	switch origin.Kind {
	case business.RunOriginGrant:
		return []relayGrantRef{{tenant: origin.Tenant, id: origin.ID}}, nil
	case business.RunOriginTrigger:
		var refs []relayGrantRef
		if origin.By != nil {
			// runNowByOrigin records one level of By: the run that ran the trigger now.
			by := *origin.By
			by.By = nil
			var refusal *trigger.FireRefusal
			if refs, refusal = s.relayGrantAuthority(ctx, by); refusal != nil {
				return nil, refusal
			}
		}
		trig, refusal := s.runningTrigger(ctx, origin)
		if refusal != nil {
			return nil, refusal
		}
		if trig.EffectiveAuthorityKind() == trigger.AuthorityGrant {
			ref := relayGrantRef{tenant: trig.Authority.GrantTenant, id: trig.Authority.GrantID}
			if !slices.Contains(refs, ref) {
				refs = append(refs, ref)
			}
		}
		return refs, nil
	}
	return nil, nil
}
