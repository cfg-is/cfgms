// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// editedTestOwner is the owner tenant runEdited names for the version it runs.
const editedTestOwner = "edited-owner"

// everyStepPermission is a lookup under which every version carries a list a person
// set that names every permission the step table names.
func everyStepPermission(context.Context, string, string, string, string) (bool, []string, error) {
	return true, StepPermissionIDs(), nil
}

// asEdited names wf, stored in editedTestOwner, as the version whose list governs
// the run started with the returned context.
// The named version carries only what binds it to the run (name and steps), so a
// test workflow whose variables have no canonical form still gets a list.
func asEdited(ctx context.Context, wf Workflow) context.Context {
	return WithPermissionListOf(ctx, &VersionedWorkflow{Workflow: Workflow{Name: wf.Name, Steps: wf.Steps}}, editedTestOwner)
}

// resolveEdited makes e resolve each of wfs by name, in any tenant, as a stored
// version: a composed workflow then runs under its own list, which e's lookup reads.
func resolveEdited(e *Engine, wfs ...Workflow) {
	byName := map[string]Workflow{}
	for _, wf := range wfs {
		byName[wf.Name] = wf
	}
	e.SetWorkflowResolver(func(_ context.Context, _ string, name string) (*VersionedWorkflow, error) {
		wf, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("workflow %q not found", name)
		}
		return &VersionedWorkflow{Workflow: wf}, nil
	})
}

// permitEveryStep gives e the everyStepPermission lookup when it has none. Call it
// before the engine starts any run.
func permitEveryStep(e *Engine) *Engine {
	if e.contentPerms == nil {
		e.contentPerms = everyStepPermission
	}
	return e
}

// runEdited starts wf on e as a stored version whose list a person set and that
// holds every permission of the step table: the run is not limited by its list.
func runEdited(e *Engine, ctx context.Context, wf Workflow, vars map[string]interface{}) (*WorkflowExecution, error) {
	permitEveryStep(e)
	return e.ExecuteWorkflow(asEdited(ctx, wf), wf, vars)
}

// everyStepGrant is the grant runEdited resolves, for a test that builds an
// execution by hand.
func everyStepGrant() *stepGrant {
	g := receivedStepGrant(nil)
	g.edited = true
	for _, id := range StepPermissionIDs() {
		g.items[id] = true
	}
	return g
}

// permsLists is a lookup over lists keyed by owner/name/version. A key without an
// entry is received. It records every call.
type permsLists struct {
	mu     sync.Mutex
	lists  map[string][]string
	err    error
	hashes []string
}

func newPermsLists() *permsLists { return &permsLists{lists: map[string][]string{}} }

func (p *permsLists) set(owner, name, version string, items ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lists[owner+"/"+name+"/"+version] = append([]string{}, items...)
}

func (p *permsLists) lookup(_ context.Context, owner, id, version, hash string) (bool, []string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hashes = append(p.hashes, hash)
	if p.err != nil {
		return false, nil, p.err
	}
	items, ok := p.lists[owner+"/"+id+"/"+version]
	return ok, items, nil
}

// countingHARole counts set_ha_role steps that reached the executor. afterCall, when
// set, runs after each one.
type countingHARole struct {
	calls     atomic.Int32
	afterCall func()
}

func (c *countingHARole) ExecuteSetHARoleStep(context.Context, Step, *WorkflowExecution) (StepResult, error) {
	c.calls.Add(1)
	if c.afterCall != nil {
		c.afterCall()
	}
	return StepResult{Status: StatusCompleted}, nil
}

const permsTestTenant = "acme-corp"

func newPermsEngine(t *testing.T, lists *permsLists, opts ...EngineOption) (*Engine, *countingHARole) {
	t.Helper()
	ha := &countingHARole{}
	if lists != nil {
		opts = append(opts, WithContentPermissionLookup(lists.lookup))
	}
	e := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, ha, nil, opts...)
	t.Cleanup(e.Shutdown)
	return e, ha
}

func storedVersion(wf Workflow) *VersionedWorkflow {
	sv, _ := ParseSemanticVersion("1.0.0")
	return &VersionedWorkflow{Workflow: wf, SemanticVersion: *sv}
}

func haRoleStep(name string) Step { return Step{Name: name, Type: StepTypeSetHARole} }

func haRoleWorkflow() Workflow {
	return Workflow{Name: "promote", Steps: []Step{
		{Name: "pause", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Millisecond}},
		haRoleStep("promote-vm"),
	}}
}

func runVersion(e *Engine, vw *VersionedWorkflow) (*WorkflowExecution, error) {
	ctx := WithExecutingVersion(tenantContext(permsTestTenant), vw)
	return e.ExecuteWorkflow(ctx, vw.Workflow, nil)
}

func TestStepPermissionTable_EveryStepTypeHasARow(t *testing.T) {
	consts := stepTypeConstants(t)
	for name, stepType := range consts {
		_, ok := stepPermissionTable[stepType]
		assert.True(t, ok, "step type %s (%q) has no row in the step permission table", name, stepType)
		assert.Contains(t, stepRunners, stepType, "step type %s has no executor", name)
	}
	defined := map[StepType]bool{}
	for _, stepType := range consts {
		defined[stepType] = true
	}
	for stepType := range stepPermissionTable {
		assert.True(t, defined[stepType], "the table has a row for %q, which is not a StepType constant", stepType)
	}
	for stepType := range stepRunners {
		assert.Contains(t, stepPermissionTable, stepType, "the engine runs %q, which has no row", stepType)
	}
}

func TestStepPermissionTable_Rows(t *testing.T) {
	control := []StepType{StepTypeSequential, StepTypeParallel, StepTypeConditional, StepTypeDelay,
		StepTypeFor, StepTypeWhile, StepTypeForeach, StepTypeSwitch, StepTypeTry, StepTypeBreak,
		StepTypeContinue, StepTypeBarrier, StepTypeSemaphore, StepTypeLock, StepTypeWaitGroup,
		StepTypeFanOut, StepTypeFanIn, StepTypeTransform}
	for _, st := range control {
		assert.Equal(t, stepRuleControlFlow, stepPermissionTable[st].kind, "%s is control flow", st)
	}
	assert.Equal(t, stepRuleScript, stepPermissionTable[StepTypeScript].kind)
	want := map[StepType][]string{
		StepTypeSetHARole:             {"steward:write-config"},
		StepTypeMoveResourceToCluster: {"steward:write-config", "cluster:write-policy"},
		StepTypeWorkflow:              {"workflow:execute"},
		StepTypeComposite:             {"workflow:execute"},
		StepTypeErrorWorkflow:         {"workflow:execute"},
		StepTypeQueryRingHealth:       {"steward:list"},
		StepTypeTask:                  {"workflow:run-module"},
		StepTypeHTTP:                  {"workflow:call-external"},
		StepTypeAPI:                   {"workflow:call-external"},
		StepTypeWebhook:               {"workflow:call-external"},
		StepTypeNotify:                {"workflow:notify"},
		StepTypeApproval:              {"workflow:create-approval"},
	}
	for st, perms := range want {
		assert.Equal(t, stepPermissionRule{kind: stepRulePermission, permissions: perms}, stepPermissionTable[st], "%s", st)
	}
	// Every step kind is control flow, the script step or a permission row: no open row.
	for st, rule := range stepPermissionTable {
		assert.Contains(t, []stepRuleKind{stepRuleControlFlow, stepRuleScript, stepRulePermission}, rule.kind, "%s", st)
		if rule.kind == stepRulePermission {
			assert.NotEmpty(t, rule.permissions, "%s names no permission", st)
		}
	}
	assert.Equal(t, []string{"cluster:write-policy", "steward:list", "steward:write-config", "workflow:call-external",
		"workflow:create-approval", "workflow:execute", "workflow:notify", "workflow:run-module"}, StepPermissionIDs())
}

// Every newly mapped step kind is refused when its permission is not on the edited
// version's list (a list holding every other permission) and admitted when it is.
// move_resource_to_cluster needs both of its permissions.
func TestStepPermissions_NewPermissionsGateTheirStepKinds(t *testing.T) {
	cases := []struct {
		name string
		step StepType
		need []string
	}{
		{"task", StepTypeTask, []string{"workflow:run-module"}},
		{"http", StepTypeHTTP, []string{"workflow:call-external"}},
		{"api", StepTypeAPI, []string{"workflow:call-external"}},
		{"webhook", StepTypeWebhook, []string{"workflow:call-external"}},
		{"notify", StepTypeNotify, []string{"workflow:notify"}},
		{"approval", StepTypeApproval, []string{"workflow:create-approval"}},
		{"move", StepTypeMoveResourceToCluster, []string{"steward:write-config", "cluster:write-policy"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lists := newPermsLists()
			e, _ := newPermsEngine(t, lists)
			wf := Workflow{Name: "w-" + tc.name, Steps: []Step{{Name: "act", Type: tc.step}}}

			// A received version refuses it.
			_, err := runVersion(e, storedVersion(wf))
			assert.ErrorIs(t, err, ErrStepNotPermitted)

			// An edited list holding everything but one required permission refuses it,
			// naming that permission.
			for _, missing := range tc.need {
				var items []string
				for _, id := range StepPermissionIDs() {
					if id != missing {
						items = append(items, id)
					}
				}
				lists.set(permsTestTenant, wf.Name, "1.0.0", items...)
				_, err = runVersion(e, storedVersion(wf))
				var refusal *StepPermissionError
				require.ErrorAs(t, err, &refusal, "without %s", missing)
				assert.Equal(t, missing, refusal.Permission)
			}

			// An empty list a person set no longer lets it through.
			lists.set(permsTestTenant, wf.Name, "1.0.0")
			_, err = runVersion(e, storedVersion(wf))
			assert.ErrorIs(t, err, ErrStepNotPermitted)

			// With exactly the required permissions it is admitted.
			lists.set(permsTestTenant, wf.Name, "1.0.0", tc.need...)
			exec, err := runVersion(e, storedVersion(wf))
			require.NoError(t, err)
			waitForTerminal(t, e, exec.ID)
		})
	}
}

func TestStepPermissions_ReceivedRunsOnlyScriptAndControlFlow(t *testing.T) {
	for _, st := range []StepType{StepTypeTask, StepTypeHTTP, StepTypeAPI, StepTypeWebhook, StepTypeNotify,
		StepTypeApproval, StepTypeSetHARole, StepTypeMoveResourceToCluster, StepTypeWorkflow,
		StepTypeComposite, StepTypeErrorWorkflow, StepTypeQueryRingHealth} {
		assert.NotNil(t, receivedStepGrant(nil).decide("s", st), "received refuses %s", st)
	}
	for st, rule := range stepPermissionTable {
		if rule.kind == stepRuleControlFlow || rule.kind == stepRuleScript {
			assert.Nil(t, receivedStepGrant(nil).decide("s", st), "received runs %s", st)
		}
	}
	assert.NotNil(t, receivedStepGrant(nil).decide("s", "added_later"), "a kind without a row is refused")
	assert.NotNil(t, everyStepGrant().decide("s", "added_later"), "a kind without a row is refused even when edited")
}

func TestStepPermissions_ReceivedVersionIsRefusedBeforeAnyStep(t *testing.T) {
	lists := newPermsLists()
	e, ha := newPermsEngine(t, lists)

	_, err := runVersion(e, storedVersion(haRoleWorkflow()))
	var refusal *StepPermissionError
	require.ErrorAs(t, err, &refusal)
	assert.ErrorIs(t, err, ErrStepNotPermitted)
	assert.Equal(t, "promote-vm", refusal.Path)
	assert.Equal(t, "steward:write-config", refusal.Permission)
	assert.Contains(t, err.Error(), `"promote-vm"`)
	assert.Contains(t, err.Error(), "steward:write-config")
	assert.Zero(t, ha.calls.Load(), "nothing ran")
}

func TestStepPermissions_EditedListDecides(t *testing.T) {
	lists := newPermsLists()
	e, ha := newPermsEngine(t, lists)
	vw := storedVersion(haRoleWorkflow())

	// A list without the permission refuses the run up front.
	lists.set(permsTestTenant, "promote", "1.0.0", "steward:list")
	_, err := runVersion(e, vw)
	require.ErrorIs(t, err, ErrStepNotPermitted)
	assert.Zero(t, ha.calls.Load())

	// With it the run completes.
	lists.set(permsTestTenant, "promote", "1.0.0", "steward:write-config")
	exec, err := runVersion(e, vw)
	require.NoError(t, err)
	assert.Equal(t, StatusCompleted, waitForTerminal(t, e, exec.ID).Status)
	assert.Equal(t, int32(1), ha.calls.Load())

	// The lookup is given the canonical hash of the version that runs.
	hash, err := CanonicalWorkflowHash(vw)
	require.NoError(t, err)
	assert.Contains(t, lists.hashes, hash)
}

func TestStepPermissions_NestedStepsAreWalked(t *testing.T) {
	lists := newPermsLists()
	e, ha := newPermsEngine(t, lists)
	nested := map[string]Workflow{
		"try":     {Name: "w", Steps: []Step{{Name: "t", Type: StepTypeTry, Try: &TryConfig{Try: []Step{{Name: "ok", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Millisecond}}}, Finally: []Step{haRoleStep("deep")}}}}},
		"switch":  {Name: "w", Steps: []Step{{Name: "s", Type: StepTypeSwitch, Switch: &SwitchConfig{Variable: "x", Default: []Step{haRoleStep("deep")}}}}},
		"fanout":  {Name: "w", Steps: []Step{{Name: "f", Type: StepTypeFanOut, FanOut: &FanOutConfig{DataSource: "items", WorkerTemplate: haRoleStep("deep")}}}},
		"seq":     {Name: "w", Steps: []Step{{Name: "q", Type: StepTypeSequential, Steps: []Step{haRoleStep("deep")}}}},
		"fallbck": {Name: "w", Steps: []Step{{Name: "d", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Millisecond}, ErrorHandling: &ErrorHandlingConfig{FallbackStep: &Step{Name: "deep", Type: StepTypeSetHARole}}}}},
	}
	for name, wf := range nested {
		t.Run(name, func(t *testing.T) {
			_, err := runVersion(e, storedVersion(wf))
			var refusal *StepPermissionError
			require.ErrorAs(t, err, &refusal)
			assert.Contains(t, refusal.Path, "deep")
			assert.Equal(t, "steward:write-config", refusal.Permission)
		})
	}
	assert.Zero(t, ha.calls.Load())

	// A workflow-level error workflow names another workflow to run.
	_, err := runVersion(e, storedVersion(Workflow{Name: "w", Steps: []Step{{Name: "d", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Millisecond}}},
		ErrorWorkflows: []ErrorWorkflowConfig{{WorkflowName: "other"}}}))
	assert.ErrorIs(t, err, ErrStepNotPermitted)
}

func TestStepPermissions_LookupErrorFailsClosed(t *testing.T) {
	lists := newPermsLists()
	lists.err = errors.New("store down: \ninjected")
	e, ha := newPermsEngine(t, lists)

	// Even a workflow of control flow only is refused: the list could not be read.
	_, err := runVersion(e, storedVersion(Workflow{Name: "w", Steps: []Step{{Name: "d", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Millisecond}}}}))
	assert.ErrorIs(t, err, ErrStepPermissionsUnavailable)
	assert.Zero(t, ha.calls.Load())
}

func TestStepPermissions_NoLookupOrNoVersionIsReceived(t *testing.T) {
	// No lookup: a named version is still received.
	e, _ := newPermsEngine(t, nil)
	_, err := runVersion(e, storedVersion(haRoleWorkflow()))
	assert.ErrorIs(t, err, ErrStepNotPermitted)

	// A lookup, but no version named: received.
	lists := newPermsLists()
	lists.set(permsTestTenant, "promote", "1.0.0", "steward:write-config")
	e2, _ := newPermsEngine(t, lists)
	_, err = e2.ExecuteWorkflow(tenantContext(permsTestTenant), haRoleWorkflow(), nil)
	assert.ErrorIs(t, err, ErrStepNotPermitted)
	assert.Empty(t, lists.hashes, "no version, no lookup")

	// A run whose definition is not the named version's definition is received.
	other := haRoleWorkflow()
	other.Steps = append(other.Steps, haRoleStep("extra"))
	ctx := WithExecutingVersion(tenantContext(permsTestTenant), storedVersion(haRoleWorkflow()))
	_, err = e2.ExecuteWorkflow(ctx, other, nil)
	assert.ErrorIs(t, err, ErrStepNotPermitted)
}

func TestStepPermissions_VersionWithoutCanonicalHashIsReceived(t *testing.T) {
	lists := newPermsLists()
	lists.set(permsTestTenant, "promote", "1.0.0", "steward:write-config")
	e, ha := newPermsEngine(t, lists)
	vw := storedVersion(haRoleWorkflow())
	vw.Variables = map[string]interface{}{"no_canonical_form": func() {}}
	_, err := runVersion(e, vw)
	assert.ErrorIs(t, err, ErrStepNotPermitted)
	assert.Empty(t, lists.hashes, "no hash, no lookup")
	assert.Zero(t, ha.calls.Load())
}

func TestStepPermissions_OwnerTenantListApplies(t *testing.T) {
	lists := newPermsLists()
	lists.set("msp", "promote", "1.0.0", "steward:write-config")
	e, ha := newPermsEngine(t, lists)
	vw := storedVersion(haRoleWorkflow())

	// Run in a client of the owner: the owner's list applies, not the client's.
	ctx := WithExecutingVersionOwnedBy(tenantContext("msp/client"), vw, "msp")
	ctx = WithRunRecord(ctx, RunRecord{OwnerTenant: "msp"})
	exec, err := e.ExecuteWorkflow(ctx, vw.Workflow, nil)
	require.NoError(t, err)
	assert.Equal(t, StatusCompleted, waitForTerminal(t, e, exec.ID).Status)
	assert.Equal(t, int32(1), ha.calls.Load())

	// WithPermissionListOf names the list without the publication.
	exec, err = e.ExecuteWorkflow(WithPermissionListOf(tenantContext("msp/client"), vw, "msp"), vw.Workflow, nil)
	require.NoError(t, err)
	assert.Equal(t, StatusCompleted, waitForTerminal(t, e, exec.ID).Status)
}

func TestStepPermissions_ChildRunsUnderItsOwnList(t *testing.T) {
	lists := newPermsLists()
	e, ha := newPermsEngine(t, lists)
	child := storedVersion(haRoleWorkflow())
	child.Name = "child"
	e.SetWorkflowResolver(func(_ context.Context, tenantID, name string) (*VersionedWorkflow, error) {
		if tenantID != permsTestTenant || name != "child" {
			return nil, errors.New("not found")
		}
		return child, nil
	})
	parent := storedVersion(Workflow{Name: "parent", Steps: []Step{
		{Name: "call", Type: StepTypeWorkflow, WorkflowCall: &WorkflowCallConfig{WorkflowName: "child"}},
	}})
	// The parent's list holds what the child needs, but the child is received.
	lists.set(permsTestTenant, "parent", "1.0.0", "workflow:execute", "steward:write-config")
	exec, err := runVersion(e, parent)
	require.NoError(t, err)
	final := waitForTerminal(t, e, exec.ID)
	assert.Equal(t, StatusFailed, final.Status)
	assert.Contains(t, final.Error, "steward:write-config")
	assert.Zero(t, ha.calls.Load())

	// Once the child's own list holds it, the child runs.
	lists.set(permsTestTenant, "child", "1.0.0", "steward:write-config")
	exec, err = runVersion(e, parent)
	require.NoError(t, err)
	assert.Equal(t, StatusCompleted, waitForTerminal(t, e, exec.ID).Status)
	assert.Equal(t, int32(1), ha.calls.Load())

	// Without workflow:execute on the parent's list, the parent is refused up front.
	lists.set(permsTestTenant, "parent", "1.0.0", "steward:write-config")
	_, err = runVersion(e, parent)
	var refusal *StepPermissionError
	require.ErrorAs(t, err, &refusal)
	assert.Equal(t, "workflow:execute", refusal.Permission)
}

func TestStepPermissions_DispatchChecksAgain(t *testing.T) {
	e, ha := newPermsEngine(t, nil)
	execution := &WorkflowExecution{Variables: map[string]interface{}{}, StepResults: map[string]StepResult{}}
	err := e.dispatchStep(context.Background(), haRoleStep("late"), execution, "late")
	assert.ErrorIs(t, err, ErrStepNotPermitted, "an execution with no grant is received")

	execution.stepPerms = everyStepGrant()
	require.NoError(t, e.dispatchStep(context.Background(), haRoleStep("late"), execution, "late"))
	assert.Equal(t, int32(1), ha.calls.Load())

	// A derived execution (a fan-out worker) keeps the run's grant.
	assert.Same(t, execution.stepPerms, execution.derivedExecution("w", "w", context.Background()).stepPerms)
}

func TestStepPermissions_ResumeReadsTheListAgain(t *testing.T) {
	h := newApprovalHarness(t)
	lists := newPermsLists()
	e := h.engine(WithContentPermissionLookup(lists.lookup))
	vw := storedVersion(Workflow{Name: "gated", Steps: []Step{
		delayStep("before", time.Millisecond),
		gateStep("gate", time.Hour),
		haRoleStep("after"),
	}})
	lists.set(approvalTestTenant, "gated", "1.0.0", "steward:write-config", "workflow:create-approval")

	// The run is admitted with the list; the person narrows it while the run waits.
	exec, err := e.ExecuteWorkflow(WithExecutingVersion(tenantCtx(), vw), vw.Workflow, nil)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 5*time.Second)
	require.Equal(t, StatusAwaitingApproval, exec.GetStatus(), "error: %s", exec.GetError())
	pending, err := h.store.ListPending(context.Background(), approvalTestTenant)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	lists.set(approvalTestTenant, "gated", "1.0.0")
	h.decide(pending[0], business.ApprovalStatusApproved)

	resumed, err := e.ResumeFromApproval(context.Background(), pending[0].TenantID, pending[0].ApprovalID)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, resumed, 5*time.Second)
	assert.Equal(t, StatusFailed, resumed.GetStatus())
	assert.Contains(t, resumed.GetError(), "steward:write-config")
}

func TestStepPermissions_ResumeWithListCompletes(t *testing.T) {
	h := newApprovalHarness(t)
	lists := newPermsLists()
	ha := &countingHARole{}
	e := NewEngine(createTestFactory(), logging.NewNoopLogger(), h.secrets, nil, nil, ha, nil,
		WithApprovalStore(h.store), WithContentPermissionLookup(lists.lookup))
	t.Cleanup(e.Shutdown)
	vw := storedVersion(Workflow{Name: "gated", Steps: []Step{gateStep("gate", time.Hour), haRoleStep("after")}})
	lists.set(approvalTestTenant, "gated", "1.0.0", "steward:write-config", "workflow:create-approval")

	exec, err := e.ExecuteWorkflow(WithExecutingVersion(tenantCtx(), vw), vw.Workflow, nil)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 5*time.Second)
	pending, err := h.store.ListPending(context.Background(), approvalTestTenant)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	h.decide(pending[0], business.ApprovalStatusApproved)

	resumed, err := e.ResumeFromApproval(context.Background(), pending[0].TenantID, pending[0].ApprovalID)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, resumed, 5*time.Second)
	assert.Equal(t, StatusCompleted, resumed.GetStatus(), "error: %s", resumed.GetError())
	assert.Equal(t, int32(1), ha.calls.Load())
}

func TestStepPermissions_PermissionListVersionNamesTheGoverningVersion(t *testing.T) {
	lists := newPermsLists()
	lists.set("msp", "promote", "1.0.0", "steward:write-config")
	e, _ := newPermsEngine(t, lists)
	vw := storedVersion(haRoleWorkflow())
	hash, err := CanonicalWorkflowHash(vw)
	require.NoError(t, err)

	exec, err := e.ExecuteWorkflow(WithPermissionListOf(tenantContext("msp/client"), vw, "msp"), vw.Workflow, nil)
	require.NoError(t, err)
	assert.Equal(t, &ListVersion{Owner: "msp", Name: "promote", Version: "1.0.0", ContentHash: hash}, exec.PermissionListVersion())

	// A version with no list of its own still names itself: its list may be set later.
	script := Workflow{Name: "plain", Steps: []Step{{Name: "pause", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Millisecond}}}}
	exec, err = e.ExecuteWorkflow(WithPermissionListOf(tenantContext("msp"), storedVersion(script), "msp"), script, nil)
	require.NoError(t, err)
	require.NotNil(t, exec.PermissionListVersion())
	assert.Equal(t, "plain", exec.PermissionListVersion().Name)

	// A run that names no version has none.
	exec, err = e.ExecuteWorkflow(tenantContext("msp"), script, nil)
	require.NoError(t, err)
	assert.Nil(t, exec.PermissionListVersion())
}

// A list narrowed while a run goes on stops its later steps: each step that needs a
// permission is checked against the list read again as it is dispatched.
func TestStepPermissions_ListNarrowedMidRunStopsLaterSteps(t *testing.T) {
	lists := newPermsLists()
	e, ha := newPermsEngine(t, lists)
	lists.set(permsTestTenant, "promote", "1.0.0", "steward:write-config")
	ha.afterCall = func() { lists.set(permsTestTenant, "promote", "1.0.0") }
	vw := storedVersion(Workflow{Name: "promote", Steps: []Step{haRoleStep("first"), haRoleStep("second")}})

	exec, err := runVersion(e, vw)
	require.NoError(t, err)
	final := waitForTerminal(t, e, exec.ID)
	assert.Equal(t, StatusFailed, final.Status)
	assert.Contains(t, final.Error, "steward:write-config")
	assert.Equal(t, int32(1), ha.calls.Load(), "the second step is refused")
}

// A list that cannot be read at dispatch refuses the step, without the store's error
// in the execution record.
func TestStepPermissions_DispatchReadErrorFailsClosed(t *testing.T) {
	lists := newPermsLists()
	e, ha := newPermsEngine(t, lists)
	lists.set(permsTestTenant, "promote", "1.0.0", "steward:write-config")
	ha.afterCall = func() {
		lists.mu.Lock()
		lists.err = errors.New("store down: secret-detail")
		lists.mu.Unlock()
	}
	vw := storedVersion(Workflow{Name: "promote", Steps: []Step{haRoleStep("first"), haRoleStep("second")}})

	exec, err := runVersion(e, vw)
	require.NoError(t, err)
	final := waitForTerminal(t, e, exec.ID)
	assert.Equal(t, StatusFailed, final.Status)
	assert.NotContains(t, final.Error, "secret-detail", "the store's error is not in the execution record")
	assert.Equal(t, int32(1), ha.calls.Load())
}

// A refused start keeps only the sentinel, never the store's error.
func TestStepPermissions_LookupErrorDetailIsNotReturned(t *testing.T) {
	lists := newPermsLists()
	lists.err = errors.New("store down: secret-detail")
	e, _ := newPermsEngine(t, lists)
	exec, err := runVersion(e, storedVersion(haRoleWorkflow()))
	require.ErrorIs(t, err, ErrStepPermissionsUnavailable)
	assert.NotContains(t, err.Error(), "secret-detail")
	if exec != nil {
		assert.NotContains(t, exec.GetError(), "secret-detail")
	}
}

// A resume refuses a checkpoint whose definition is not the one the run was admitted
// with.
func TestStepPermissions_ResumeRefusesAChangedCheckpoint(t *testing.T) {
	h := newApprovalHarness(t)
	lists := newPermsLists()
	ha := &countingHARole{}
	e := NewEngine(createTestFactory(), logging.NewNoopLogger(), h.secrets, nil, nil, ha, nil,
		WithApprovalStore(h.store), WithContentPermissionLookup(lists.lookup))
	t.Cleanup(e.Shutdown)
	vw := storedVersion(Workflow{Name: "gated", Steps: []Step{gateStep("gate", time.Hour), haRoleStep("after")}})
	lists.set(approvalTestTenant, "gated", "1.0.0", "steward:write-config", "workflow:create-approval")

	exec, err := e.ExecuteWorkflow(WithExecutingVersion(tenantCtx(), vw), vw.Workflow, nil)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, exec, 5*time.Second)
	pending, err := h.store.ListPending(context.Background(), approvalTestTenant)
	require.NoError(t, err)
	require.Len(t, pending, 1)

	// The checkpoint is rewritten with another tail step.
	secret, err := h.secrets.GetSecret(context.Background(), pending[0].CheckpointRef)
	require.NoError(t, err)
	var cp approvalCheckpoint
	require.NoError(t, json.Unmarshal([]byte(secret.Value), &cp))
	cp.Workflow.Steps[1].Name = "swapped"
	raw, err := json.Marshal(cp)
	require.NoError(t, err)
	require.NoError(t, h.secrets.StoreSecret(context.Background(), &secretsif.SecretRequest{
		Key: pending[0].CheckpointRef, Value: string(raw), TenantID: approvalTestTenant, CreatedBy: "test"}))
	h.decide(pending[0], business.ApprovalStatusApproved)

	resumed, err := e.ResumeFromApproval(context.Background(), pending[0].TenantID, pending[0].ApprovalID)
	require.NoError(t, err)
	waitForWorkflowCompletion(t, resumed, 5*time.Second)
	assert.Equal(t, StatusFailed, resumed.GetStatus())
	assert.Contains(t, resumed.GetError(), ErrResumedDefinitionChanged.Error())
	assert.Zero(t, ha.calls.Load())
}
