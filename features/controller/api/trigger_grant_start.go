// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// triggerEventSource is the event source of a grant run a trigger opens.
const triggerEventSource = "trigger"

// grantFireStarter starts each target of a grant-authority fire as a real grant run: a
// run binding opened with AutomationRunStore.Begin (the grant's open-run cap applies),
// then the restricted start the grant workflow route uses (startGrantRun). The binding
// is ended when the execution reaches a terminal state.
type grantFireStarter struct {
	s       *Server
	engine  *workflow.Engine
	grant   *AutomationGrant
	trig    *trigger.Trigger
	version *workflow.VersionedWorkflow
	// versionOwner is the tenant that owns version (FirePlan.OwnerTenant): the trigger's
	// tenant, or for a script-run workflow the tenant whose library holds the script.
	versionOwner string
	firedAt      time.Time
	// runNowBy is the person who ran the trigger now when that is not its owner.
	runNowBy *business.RunOrigin
}

// StartRun implements trigger.RunStarter.
func (g *grantFireStarter) StartRun(ctx context.Context, target string, vars map[string]interface{}, fanoutID string) (*workflow.WorkflowExecution, error) {
	store := g.s.automationRunStore()
	if store == nil || g.engine == nil {
		return nil, errors.New("grant runs are not available")
	}
	// Unique per fire and target: an event ref binds one tenant.
	fire := fanoutID
	if fire == "" {
		fire = g.firedAt.UTC().Format(time.RFC3339Nano)
	}
	run, err := store.Begin(ctx, g.grant, target, triggerEventSource, g.trig.ID+"/"+fire+"/"+target)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", trigger.ErrGrantRunRefused, err)
	}
	owner := ""
	if g.versionOwner != target {
		owner = g.versionOwner
	}
	// The run is the stored version of the version's owner: it is held to that version's
	// permission list (Epic #6900) — for a script-run workflow whose script an ancestor's
	// library holds, that ancestor's — and the engine verifies its Publication at start
	// when the version calls other workflows, so they run at the versions that
	// Publication binds.
	listCtx := workflow.WithExecutingVersionOwnedBy(ctx, g.version, owner)
	exec, err := g.s.startGrantRun(listCtx, g.engine, store, run, trigger.RunWorkflow(g.trig, g.version), workflow.RunRecord{
		StartedBy:   workflow.RunInitiator{Kind: workflow.RunInitiatorTrigger, ID: g.trig.ID},
		Authority:   workflow.RunAuthorityGrant,
		Version:     g.version.SemanticVersion.String(),
		OwnerTenant: owner,
		FanoutID:    fanoutID,
		GrantID:     g.grant.ID,
		Origin:      trigger.RunOrigin(g.trig, g.runNowBy, g.firedAt),
	}, vars)
	if err != nil || exec == nil {
		g.endRun(context.WithoutCancel(ctx), store, run)
		return exec, err
	}
	// The binding is ended when the run ends, which is after this fire has returned: the
	// context keeps the fire's values and drops its cancellation.
	g.endRunWhenDone(context.WithoutCancel(ctx), store, run, exec)
	return exec, nil
}

// endRunWhenDone ends the run binding on store when exec reaches a terminal state. The
// goroutine that waits is tracked in grantRunEndWG, which Close waits on, and a run
// still going when shutdown begins is not ended: the goroutine returns without
// writing, so nothing touches the run store after Close. Such a binding expires after
// MaxAutomationRunLifetime, as when the process stops. Once shutdown has begun, no
// goroutine starts.
func (g *grantFireStarter) endRunWhenDone(ctx context.Context, store *AutomationRunStore, run *RunBinding, exec *workflow.WorkflowExecution) {
	if !g.s.trackGrantRunEnd() {
		return
	}
	shutdown := g.s.shutdownContext()
	go func() {
		defer g.s.grantRunEndWG.Done()
		g.awaitRunEnd(ctx, shutdown, store, run, exec)
	}()
}

// awaitRunEnd waits for exec to finish and then ends run on store, unless shutdown
// comes first. When both are ready at once select may pick either, so shutdown is
// checked again before the write: a run that ends as Close begins is not ended. A
// write that passed the check before shutdown began is waited for by Close, up to
// Close's deadline.
func (g *grantFireStarter) awaitRunEnd(ctx, shutdown context.Context, store *AutomationRunStore, run *RunBinding, exec *workflow.WorkflowExecution) {
	select {
	case <-exec.Done:
	case <-shutdown.Done():
		return
	}
	// A run suspended at an approval gate has not ended: its tail resumes under the
	// same run binding, which expires after MaxAutomationRunLifetime.
	if shutdown.Err() != nil || exec.GetStatus() == workflow.StatusAwaitingApproval {
		return
	}
	g.endRun(ctx, store, run)
}

// trackGrantRunEnd counts one run-end goroutine in grantRunEndWG and reports true, or
// reports false once shutdown has begun. The check and the Add run as one step under
// grantRunEndMu, which Close takes (closeGrantRunEnd) right after it cancels the
// shutdown context and before it waits, so no Add can race that Wait.
func (s *Server) trackGrantRunEnd() bool {
	s.grantRunEndMu.Lock()
	defer s.grantRunEndMu.Unlock()
	if s.grantRunEndClosed || s.shutdownContext().Err() != nil {
		return false
	}
	s.grantRunEndWG.Add(1)
	return true
}

// closeGrantRunEnd stops new run-end goroutines from being counted. Close calls it
// when it begins, before it waits on grantRunEndWG.
func (s *Server) closeGrantRunEnd() {
	s.grantRunEndMu.Lock()
	defer s.grantRunEndMu.Unlock()
	s.grantRunEndClosed = true
}

// endRun ends the run binding on store, the run store that opened it with Begin: the
// server's grant store may have been cleared or replaced since the run started. A failure
// is logged (the binding still expires after MaxAutomationRunLifetime).
func (g *grantFireStarter) endRun(ctx context.Context, store *AutomationRunStore, run *RunBinding) {
	if _, err := store.End(ctx, run.GrantTenantID, run.ID); err != nil {
		g.s.logger.Warn("Trigger grant run binding could not be ended",
			"trigger_id", logging.RedactedID(g.trig.ID), "error", logging.SanitizeLogValue(err.Error()))
	}
}
