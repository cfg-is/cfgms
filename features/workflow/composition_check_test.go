// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// callingSteps is one step of each kind that calls another workflow, each naming child.
func callingSteps() map[string]Step {
	return map[string]Step{
		"workflow":       {Name: "call", Type: StepTypeWorkflow, WorkflowCall: &WorkflowCallConfig{WorkflowName: "child"}},
		"error_workflow": {Name: "handle", Type: StepTypeErrorWorkflow, ErrorWorkflow: &ErrorWorkflowConfig{WorkflowName: "child"}},
		"composite": {Name: "compose", Type: StepTypeComposite, Composite: &CompositeConfig{
			Strategy: CompositionStrategySequential, Components: []WorkflowComponent{{Name: "c1", WorkflowName: "child"}},
		}},
		"async workflow": {Name: "call-async", Type: StepTypeWorkflow, WorkflowCall: &WorkflowCallConfig{WorkflowName: "child", Async: true}},
		"async error_workflow": {Name: "handle-async", Type: StepTypeErrorWorkflow,
			ErrorWorkflow: &ErrorWorkflowConfig{WorkflowName: "child", Async: true}},
		"async composite": {Name: "compose-async", Type: StepTypeComposite, Composite: &CompositeConfig{
			Strategy: CompositionStrategySequential, Components: []WorkflowComponent{{Name: "c1", WorkflowName: "child", Async: true}},
		}},
	}
}

// composedCheckEngine is an engine over store whose called workflows resolve from a real
// workflow store holding child@1.0.0 in tenant, with the check the controller installs and
// no Publication verifier.
func composedCheckEngine(t *testing.T, store business.WorkflowExecutionStore, tenant string, child *VersionedWorkflow) *Engine {
	t.Helper()
	cs := openTestConfigStore(t)
	if child == nil {
		child = &VersionedWorkflow{Workflow: Workflow{Name: "child", Steps: []Step{delayStep("child-ran", time.Millisecond)}},
			SemanticVersion: SemanticVersion{Major: 1}}
	}
	require.NoError(t, NewWorkflowStore(cs, tenant).StoreWorkflow(context.Background(), child))
	e := newExecutionStoreEngine(t, store)
	e.SetWorkflowResolver(NewStoreWorkflowResolver(cs))
	e.SetComposedWorkflowCheck(NewComposedWorkflowCheck(nil))
	return e
}

// caseTenants returns a function that names a new tenant at each call. The cases of a test
// share one execution store, so a tenant of its own is what keeps the runs of a case apart.
func caseTenants() func() string {
	n := 0
	return func() string {
		n++
		return fmt.Sprintf("client-%d", n)
	}
}

// childRuns is every execution of child in tenant.
func childRuns(t *testing.T, e *Engine, tenant string) []*WorkflowExecution {
	t.Helper()
	all, err := e.ListExecutions(context.Background(), tenant)
	require.NoError(t, err)
	var out []*WorkflowExecution
	for _, ex := range all {
		if ex.WorkflowName == "child" {
			out = append(out, ex)
		}
	}
	return out
}

// finishedRun waits for exec to end and returns it.
func finishedRun(t *testing.T, exec *WorkflowExecution) *WorkflowExecution {
	t.Helper()
	waitForWorkflowCompletion(t, exec, 10*time.Second)
	return exec
}

// relayRecord is the record of a person start a run with origin asked through the
// steward relay: caller authority, started by the relay, the asking run's origin.
func relayRecord(origin business.RunOrigin) RunRecord {
	return RunRecord{StartedBy: RunInitiator{Kind: RunInitiatorRelay, ID: "relay:dev-1:exec-1"},
		Authority: RunAuthorityCaller, Version: "1.0.0", Origin: &origin}
}

// TestCalledWorkflow_RunUnderTriggerOrGrantCallsNone: a run whose record names a
// trigger owner's or a grant's authority, a run of a shared version, a run started
// through the relay by a trigger's or a grant's run, a run started through the relay
// whose record names no known origin, a grant-bound run,
// a run with no record and a run whose record names an authority not known each fail
// the call at load, for every kind of call: nothing of the called workflow runs and the
// run fails.
func TestCalledWorkflow_RunUnderTriggerOrGrantCallsNone(t *testing.T) {
	t.Parallel()
	starts := map[string]func(e *Engine, tenant string, wf Workflow) (*WorkflowExecution, error){
		"trigger owner authority": func(e *Engine, tenant string, wf Workflow) (*WorkflowExecution, error) {
			return runEdited(e, runRecordCtx(tenant, RunRecord{StartedBy: RunInitiator{Kind: RunInitiatorTrigger, ID: "t1"},
				Authority: RunAuthorityOwner, Version: "1.0.0"}), wf, nil)
		},
		"grant authority": func(e *Engine, tenant string, wf Workflow) (*WorkflowExecution, error) {
			return runEdited(e, runRecordCtx(tenant, RunRecord{StartedBy: RunInitiator{Kind: RunInitiatorAutomationGrant, ID: "g1"},
				Authority: RunAuthorityGrant, Version: "1.0.0"}), wf, nil)
		},
		"shared version": func(e *Engine, tenant string, wf Workflow) (*WorkflowExecution, error) {
			return runEdited(e, runRecordCtx(tenant, RunRecord{StartedBy: RunInitiator{Kind: RunInitiatorUser, ID: "u1"},
				Authority: RunAuthorityCaller, Version: "1.0.0", Shared: true}), wf, nil)
		},
		"no record": func(e *Engine, tenant string, wf Workflow) (*WorkflowExecution, error) {
			return runEdited(e, execStoreCtx(tenant), wf, nil)
		},
		"authority not known": func(e *Engine, tenant string, wf Workflow) (*WorkflowExecution, error) {
			return runEdited(e, runRecordCtx(tenant, RunRecord{StartedBy: RunInitiator{Kind: RunInitiatorUser, ID: "u1"},
				Authority: "someone-else", Version: "1.0.0"}), wf, nil)
		},
		"relay start by a trigger's run": func(e *Engine, tenant string, wf Workflow) (*WorkflowExecution, error) {
			return runEdited(e, runRecordCtx(tenant, relayRecord(business.RunOrigin{Kind: business.RunOriginTrigger,
				ID: "t1", Tenant: "msp-a", Owner: "u1"})), wf, nil)
		},
		"relay start by a grant's run": func(e *Engine, tenant string, wf Workflow) (*WorkflowExecution, error) {
			return runEdited(e, runRecordCtx(tenant, relayRecord(business.RunOrigin{Kind: business.RunOriginGrant,
				ID: "g1", Tenant: "msp-a"})), wf, nil)
		},
		"relay start with no origin": func(e *Engine, tenant string, wf Workflow) (*WorkflowExecution, error) {
			rec := relayRecord(business.RunOrigin{})
			rec.Origin = nil
			return runEdited(e, runRecordCtx(tenant, rec), wf, nil)
		},
		"relay start with an origin not known": func(e *Engine, tenant string, wf Workflow) (*WorkflowExecution, error) {
			return runEdited(e, runRecordCtx(tenant, relayRecord(business.RunOrigin{Kind: business.RunOriginPerson})), wf, nil)
		},
		"relay start with an origin of a kind not known": func(e *Engine, tenant string, wf Workflow) (*WorkflowExecution, error) {
			return runEdited(e, runRecordCtx(tenant, relayRecord(business.RunOrigin{Kind: "share", ID: "s1"})), wf, nil)
		},
		"grant binding, no record": func(e *Engine, tenant string, wf Workflow) (*WorkflowExecution, error) {
			permitEveryStep(e)
			return e.ExecuteRestrictedWorkflow(asEdited(execStoreCtx(tenant), wf), wf, nil,
				RestrictedRun{RunID: "run-1", GrantID: "grant-1", Ceiling: tenant})
		},
	}
	authorityUnknown := map[string]bool{"authority not known": true, "no record": true, "relay start with no origin": true,
		"relay start with an origin not known": true, "relay start with an origin of a kind not known": true}
	store := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	nextTenant := caseTenants()
	for startName, start := range starts {
		for kind, step := range callingSteps() {
			t.Run(startName+"/"+kind, func(t *testing.T) {
				tenant := nextTenant()
				e := composedCheckEngine(t, store, tenant, nil)
				exec, err := start(e, tenant, Workflow{Name: "outer", Steps: []Step{step}})
				require.NoError(t, err)
				got := finishedRun(t, exec)
				assert.Equal(t, StatusFailed, got.GetStatus(), "the call fails the run")
				want := ErrCalledWorkflowNotPinned
				if authorityUnknown[startName] {
					want = ErrCalledWorkflowAuthorityUnknown
				}
				assert.Contains(t, got.GetError(), want.Error())
				assert.Empty(t, childRuns(t, e, tenant), "nothing of the called workflow runs")
			})
		}
	}
}

// TestCalledWorkflow_PersonsOwnRunCallsAsBefore: a person's own run (caller authority),
// started by a person or an API key, or through the relay by a person's or a key's run, runs an unpublished called workflow, for every kind
// of call.
func TestCalledWorkflow_PersonsOwnRunCallsAsBefore(t *testing.T) {
	t.Parallel()
	starts := map[string]RunRecord{
		"person's own run": {StartedBy: RunInitiator{Kind: RunInitiatorUser, ID: "u1"},
			Authority: RunAuthorityCaller, Version: "1.0.0"},
		"person's run by an API key": {StartedBy: RunInitiator{Kind: RunInitiatorAPIKey, ID: "k1"},
			Authority: RunAuthorityCaller, Version: "1.0.0"},
		"relay start by a person's run":   relayRecord(business.RunOrigin{Kind: business.RunOriginPerson, ID: "u1"}),
		"relay start by an API key's run": relayRecord(business.RunOrigin{Kind: business.RunOriginAPIKey, ID: "k1"}),
	}
	store := openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db"))
	nextTenant := caseTenants()
	for startName, record := range starts {
		for kind, step := range callingSteps() {
			t.Run(startName+"/"+kind, func(t *testing.T) {
				tenant := nextTenant()
				e := composedCheckEngine(t, store, tenant, nil)
				exec, err := runEdited(e, runRecordCtx(tenant, record), Workflow{Name: "outer", Steps: []Step{step}}, nil)
				require.NoError(t, err)
				got := finishedRun(t, exec)
				assert.Equal(t, StatusCompleted, got.GetStatus(), got.GetError())
				require.Eventually(t, func() bool {
					runs := childRuns(t, e, tenant)
					return len(runs) == 1 && runs[0].GetStatus() == StatusCompleted
				}, 10*time.Second, 10*time.Millisecond, "the called workflow ran")
			})
		}
	}
}

// TestCalledWorkflow_PublishedChildWithoutVerifierIsRefused: in a person's own run, a
// called version that carries a Publication runs only when it verifies now; with no
// verifier installed nothing can verify it, so the call fails and nothing of it runs. The
// controller's verifier is exercised end to end in features/controller/api.
func TestCalledWorkflow_PublishedChildWithoutVerifierIsRefused(t *testing.T) {
	published := &VersionedWorkflow{Workflow: Workflow{Name: "child", Steps: []Step{delayStep("child-ran", time.Millisecond)}},
		SemanticVersion: SemanticVersion{Major: 1}, Publication: &Publication{ContentHash: "recorded"}}
	ctx := runRecordCtx("client-1", RunRecord{StartedBy: RunInitiator{Kind: RunInitiatorUser, ID: "u1"},
		Authority: RunAuthorityCaller, Version: "1.0.0"})
	e := composedCheckEngine(t, openSQLiteExecutionStore(t, filepath.Join(t.TempDir(), "cfgms.db")), "client-1", published)
	exec, err := runEdited(e, ctx, Workflow{Name: "outer", Steps: []Step{callingSteps()["workflow"]}}, nil)
	require.NoError(t, err)
	got := finishedRun(t, exec)
	assert.Equal(t, StatusFailed, got.GetStatus())
	assert.Contains(t, got.GetError(), ErrCalledWorkflowNotVerified.Error())
	assert.Empty(t, childRuns(t, e, "client-1"))
}

// TestCalledWorkflow_RelayStartedRunKeepsTheRuleAfterApproval: a run started through the
// relay that suspends at an approval gate and resumes from its checkpoint keeps its
// origin: a trigger's run's start still calls no other workflow after the gate (the call
// fails at load and nothing of it runs), and a person's run's start calls it as before.
func TestCalledWorkflow_RelayStartedRunKeepsTheRuleAfterApproval(t *testing.T) {
	cases := map[string]struct {
		origin business.RunOrigin
		want   ExecutionStatus
	}{
		"trigger's run": {origin: business.RunOrigin{Kind: business.RunOriginTrigger, ID: "t1", Tenant: "msp-a", Owner: "u1"}, want: StatusFailed},
		"person's run":  {origin: business.RunOrigin{Kind: business.RunOriginPerson, ID: "u1"}, want: StatusCompleted},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newApprovalHarness(t)
			e := h.engine()
			cs := openTestConfigStore(t)
			require.NoError(t, NewWorkflowStore(cs, approvalTestTenant).StoreWorkflow(context.Background(), &VersionedWorkflow{
				Workflow: Workflow{Name: "child", Steps: []Step{delayStep("child-ran", time.Millisecond)}}, SemanticVersion: SemanticVersion{Major: 1}}))
			e.SetWorkflowResolver(NewStoreWorkflowResolver(cs))
			e.SetComposedWorkflowCheck(NewComposedWorkflowCheck(nil))

			wf := Workflow{Name: "outer", Steps: []Step{gateStep("gate", time.Hour), callingSteps()["workflow"]}}
			exec, err := runEdited(e, runRecordCtx(approvalTestTenant, relayRecord(tc.origin)), wf, nil)
			require.NoError(t, err)
			waitForWorkflowCompletion(t, exec, 5*time.Second)
			require.Equal(t, StatusAwaitingApproval, exec.GetStatus(), exec.GetError())
			pending, err := h.store.ListPending(context.Background(), approvalTestTenant)
			require.NoError(t, err)
			require.Len(t, pending, 1)
			h.decide(pending[0], business.ApprovalStatusApproved)

			resumed, err := e.ResumeFromApproval(context.Background(), approvalTestTenant, pending[0].ApprovalID)
			require.NoError(t, err)
			waitForWorkflowCompletion(t, resumed, 10*time.Second)
			got, named := resumed.Record.RunOrigin()
			require.True(t, named, "the resumed run names its origin")
			assert.Equal(t, tc.origin.Kind, got.Kind)
			assert.Equal(t, tc.want, resumed.GetStatus(), resumed.GetError())

			all, err := e.ListExecutions(context.Background(), approvalTestTenant)
			require.NoError(t, err)
			var children int
			for _, ex := range all {
				if ex.WorkflowName == "child" {
					children++
				}
			}
			if tc.want == StatusFailed {
				assert.Contains(t, resumed.GetError(), ErrCalledWorkflowNotPinned.Error())
				assert.Zero(t, children, "nothing of the called workflow runs")
				return
			}
			assert.Equal(t, 1, children, "the called workflow ran")
		})
	}
}
