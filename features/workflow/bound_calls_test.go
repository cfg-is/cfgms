// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/operatorpayload"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// A run calls each workflow at the version its publication binds. These tests run the
// real engine over a real workflow store, with Publications that are real P-256
// signatures over the publish envelope (workflow bindings included, resolved by
// ResolveWorkflowBindings), verified through VerifyPublication with a real revocation
// record per signer.

// boundHarness is an engine whose called workflows resolve from a real workflow store in
// approvalTestTenant, as the controller wires it, with two signers: one publishes the
// calling versions, the other the called ones, so a revocation can reach one alone.
type boundHarness struct {
	approvals *approvalHarness
	engine    *Engine
	cs        cfgconfig.ConfigStore
	caller    *enginePublisher
	callee    *enginePublisher
	scripts   *countingScriptExecutor
	mu        sync.Mutex
	revoked   map[string]time.Time
	// beforeEngineVerify, when set, runs once before the engine's next Publication
	// verification (not the composed check's): it stands for what changes between the
	// controller's start check and the engine's admission.
	beforeEngineVerify func() error
}

func newBoundHarness(t *testing.T) *boundHarness {
	t.Helper()
	h := &boundHarness{
		approvals: newApprovalHarness(t),
		cs:        pkgtesting.SetupTestStorage(t).GetConfigStore(),
		caller:    newEnginePublisher(t),
		callee:    newEnginePublisher(t),
		scripts:   &countingScriptExecutor{},
		revoked:   map[string]time.Time{},
	}
	h.callee.accountID = "publisher-2"
	h.engine = permitEveryStep(h.approvals.engine(WithScriptStepExecutor(h.scripts), WithPublicationVerifier(h.engineVerifier)))
	h.engine.SetWorkflowResolver(NewStoreWorkflowResolver(h.cs))
	h.engine.SetWorkflowVersionResolver(NewStoreWorkflowVersionResolver(h.cs))
	h.engine.SetComposedWorkflowCheck(NewComposedWorkflowCheck(h.verify))
	return h
}

// verify is the CalledVersionVerifier: VerifyPublication against the two signers and
// their revocation records.
func (h *boundHarness) verify(ctx context.Context, tenantID string, vw *VersionedWorkflow) error {
	return VerifyPublication(ctx, tenantID, vw, func(_ context.Context, id string) (PublicationSigner, error) {
		for _, p := range []*enginePublisher{h.caller, h.callee} {
			if p.accountID == id {
				return p, nil
			}
		}
		return nil, nil
	}, func(_ context.Context, id string) (time.Time, bool, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		at, found := h.revoked[id]
		return at, found, nil
	})
}

// engineVerifier is the engine's PublicationVerifier over the same records, in the
// tenant the engine names (PublicationTenant).
func (h *boundHarness) engineVerifier(ctx context.Context, vw *VersionedWorkflow) error {
	h.mu.Lock()
	hook := h.beforeEngineVerify
	h.beforeEngineVerify = nil
	h.mu.Unlock()
	if hook != nil {
		if err := hook(); err != nil {
			return err
		}
	}
	return h.verify(ctx, PublicationTenant(ctx), vw)
}

// onEngineVerify sets hook to run once before the engine's next verification.
func (h *boundHarness) onEngineVerify(hook func() error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.beforeEngineVerify = hook
}

// revoke records an administrator's revocation of what p set up.
func (h *boundHarness) revoke(p *enginePublisher) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.revoked[p.accountID] = time.Now().Add(2 * time.Hour) // after every ceremony these tests began
}

// store stores vw in approvalTestTenant's workflow store.
func (h *boundHarness) store(t *testing.T, vw *VersionedWorkflow) *VersionedWorkflow {
	t.Helper()
	require.NoError(t, NewWorkflowStore(h.cs, approvalTestTenant).StoreWorkflow(context.Background(), vw))
	return vw
}

// publish publishes wf at major.0.0 as p, binding each workflow it calls the way the
// publish route does (ResolveWorkflowBindings), and stores it.
func (h *boundHarness) publish(t *testing.T, p *enginePublisher, wf Workflow, major int) *VersionedWorkflow {
	t.Helper()
	vw := versionOf(wf, major)
	vw.Version = vw.SemanticVersion.String()
	bindings, err := ResolveWorkflowBindings(context.Background(), approvalTestTenant, vw,
		WorkflowBindingLookup{ConfigStore: h.cs, Verify: h.verify})
	require.NoError(t, err)
	p.publishCalling(t, vw, nil, bindings)
	return h.store(t, vw)
}

// child publishes child@major as the callee signer, one delay step named step.
func (h *boundHarness) child(t *testing.T, major int, step string) *VersionedWorkflow {
	t.Helper()
	return h.publish(t, h.callee, Workflow{Name: "child", Steps: []Step{delayStep(step, time.Millisecond)}}, major)
}

// callingParent publishes parent@1 as the caller signer: a delay step, then call.
func (h *boundHarness) callingParent(t *testing.T, call Step) *VersionedWorkflow {
	t.Helper()
	return h.publish(t, h.caller, Workflow{Name: "parent", Steps: afterDelay(call)}, 1)
}

// start runs vw as the stored version named, under rec.
func (h *boundHarness) start(t *testing.T, vw *VersionedWorkflow, rec RunRecord) *WorkflowExecution {
	t.Helper()
	exec, err := h.engine.ExecuteWorkflow(WithExecutingVersion(runRecordCtx(approvalTestTenant, rec), vw), vw.Workflow, nil)
	require.NoError(t, err)
	return exec
}

// runsOf is every execution of name in approvalTestTenant, once each has ended.
func (h *boundHarness) runsOf(t *testing.T, name string) []*WorkflowExecution {
	t.Helper()
	all, err := h.engine.ListExecutions(context.Background(), approvalTestTenant)
	require.NoError(t, err)
	var out []*WorkflowExecution
	for _, ex := range all {
		if ex.WorkflowName == name {
			out = append(out, ex)
		}
	}
	return out
}

// triggersRunRecord is the record of a trigger's run: owner authority.
var triggersRunRecord = RunRecord{StartedBy: RunInitiator{Kind: RunInitiatorTrigger, ID: "t1"}, Authority: RunAuthorityOwner, Version: "1.0.0"}

// personsRunRecord is the record of a person's own run.
var personsRunRecord = RunRecord{StartedBy: RunInitiator{Kind: RunInitiatorUser, ID: "u1"}, Authority: RunAuthorityCaller, Version: "1.0.0"}

// TestBoundCalls_RunCallsTheBoundVersionNeverTheLatest: a run of a published version,
// started by a trigger's owner, a grant's authority, a share or a person, calls each
// workflow at the version its Publication binds, for every kind of call, even once the
// called name has a newer unpublished version and a newer published one. The called
// run's record names the bound version.
func TestBoundCalls_RunCallsTheBoundVersionNeverTheLatest(t *testing.T) {
	records := map[string]RunRecord{
		"trigger owner": triggersRunRecord,
		"grant authority": {StartedBy: RunInitiator{Kind: RunInitiatorAutomationGrant, ID: "g1"},
			Authority: RunAuthorityGrant, Version: "1.0.0"},
		"shared version": {StartedBy: RunInitiator{Kind: RunInitiatorUser, ID: "u1"},
			Authority: RunAuthorityCaller, Version: "1.0.0", Shared: true},
		"person": personsRunRecord,
	}
	for recName, rec := range records {
		for kind, call := range callingSteps() {
			t.Run(recName+"/"+kind, func(t *testing.T) {
				h := newBoundHarness(t)
				h.child(t, 1, "bound-child-step")
				parent := h.callingParent(t, call)
				require.Len(t, parent.Publication.WorkflowBindings, 1)
				h.store(t, versionOf(Workflow{Name: "child", Steps: []Step{delayStep("draft-child-step", time.Millisecond)}}, 3))
				h.child(t, 2, "newer-published-child-step")

				exec := finishedRun(t, h.start(t, parent, rec))
				require.Equal(t, StatusCompleted, exec.GetStatus(), exec.GetError())
				require.Eventually(t, func() bool {
					runs := h.runsOf(t, "child")
					return len(runs) == 1 && runs[0].GetStatus() == StatusCompleted
				}, 10*time.Second, 10*time.Millisecond, "the bound child ran")
				child := h.runsOf(t, "child")[0]
				assert.Equal(t, []string{"bound-child-step"}, ranSteps(child), "the bound version ran, not the latest")
				require.NotNil(t, child.Record)
				assert.Equal(t, "1.0.0", child.Record.Version, "the called run names the bound version")
			})
		}
	}
}

// TestBoundCalls_GrantBoundRunCallsTheBoundVersion: a grant-bound (restricted) run of a
// published calling version runs the bound child, which needs no approval of its own; the
// child's script steps keep the grant's rule and are refused. A grant-bound run of an
// unpublished calling version calls nothing.
func TestBoundCalls_GrantBoundRunCallsTheBoundVersion(t *testing.T) {
	grantRecord := RunRecord{StartedBy: RunInitiator{Kind: RunInitiatorAutomationGrant, ID: "g1"}, Authority: RunAuthorityGrant, Version: "1.0.0"}
	restrict := func(h *boundHarness, vw *VersionedWorkflow) (*WorkflowExecution, error) {
		ctx := WithExecutingVersion(runRecordCtx(approvalTestTenant, grantRecord), vw)
		return h.engine.ExecuteRestrictedWorkflow(ctx, vw.Workflow, nil,
			RestrictedRun{RunID: "run-1", GrantID: "g1", Ceiling: approvalTestTenant})
	}

	t.Run("bound", func(t *testing.T) {
		h := newBoundHarness(t)
		h.child(t, 1, "bound-child-step")
		parent := h.callingParent(t, callingSteps()["workflow"])
		h.child(t, 2, "newer-child-step")
		exec, err := restrict(h, parent)
		require.NoError(t, err)
		require.Equal(t, StatusCompleted, finishedRun(t, exec).GetStatus(), exec.GetError())
		children := h.runsOf(t, "child")
		require.Len(t, children, 1)
		assert.Equal(t, []string{"bound-child-step"}, ranSteps(children[0]))
	})
	t.Run("bound child's script step", func(t *testing.T) {
		h := newBoundHarness(t)
		h.publish(t, h.callee, Workflow{Name: "child", Steps: []Step{scriptStep("child-script")}}, 1)
		parent := h.callingParent(t, callingSteps()["workflow"])
		exec, err := restrict(h, parent)
		require.NoError(t, err)
		got := finishedRun(t, exec)
		assert.Equal(t, StatusFailed, got.GetStatus())
		assert.Contains(t, got.GetError(), ErrScriptStepNotRestricted.Error())
		assert.Zero(t, h.scripts.runs.Load(), "the grant's script rule holds for the child")
	})
	t.Run("unbound", func(t *testing.T) {
		h := newBoundHarness(t)
		h.child(t, 1, "child-step")
		parent := h.store(t, versionOf(Workflow{Name: "parent", Steps: afterDelay(callingSteps()["workflow"])}, 1))
		exec, err := restrict(h, parent)
		require.NoError(t, err)
		got := finishedRun(t, exec)
		assert.Equal(t, StatusFailed, got.GetStatus())
		assert.Contains(t, got.GetError(), ErrCalledWorkflowNotPinned.Error())
		assert.Empty(t, h.runsOf(t, "child"))
	})
}

// TestBoundCalls_BoundChildRunsAsItsPublishedVersion: in a person's run of a published
// caller, a bound child's script step runs under the child's own verified Publication.
func TestBoundCalls_BoundChildRunsAsItsPublishedVersion(t *testing.T) {
	h := newBoundHarness(t)
	h.publish(t, h.callee, Workflow{Name: "child", Steps: []Step{scriptStep("child-script")}}, 1)
	parent := h.callingParent(t, callingSteps()["workflow"])

	exec := finishedRun(t, h.start(t, parent, personsRunRecord))
	require.Equal(t, StatusCompleted, exec.GetStatus(), exec.GetError())
	require.Eventually(t, func() bool { return h.scripts.runs.Load() == 1 }, 10*time.Second, 10*time.Millisecond,
		"the child's script step ran: the child is its own published version")
	children := h.runsOf(t, "child")
	require.Len(t, children, 1)
	assert.Equal(t, StatusCompleted, children[0].GetStatus(), children[0].GetError())
}

// TestBoundCalls_CallerRefusedWhenTheBoundVersionNoLongerHolds: a bound child whose
// signer's set-up was revoked, whose content changed after it was published, or that was
// removed, is refused when it loads, in a trigger's run and in a person's run alike:
// nothing of it runs and the run fails. A grandchild that no longer verifies is refused
// the same way, one level down.
func TestBoundCalls_CallerRefusedWhenTheBoundVersionNoLongerHolds(t *testing.T) {
	breaks := map[string]func(t *testing.T, h *boundHarness, child *VersionedWorkflow){
		"signer's set-up revoked": func(_ *testing.T, h *boundHarness, _ *VersionedWorkflow) { h.revoke(h.callee) },
		"content changed": func(t *testing.T, h *boundHarness, child *VersionedWorkflow) {
			child.Steps = []Step{delayStep("swapped-step", time.Millisecond)}
			h.store(t, child)
		},
		"version removed": func(t *testing.T, h *boundHarness, child *VersionedWorkflow) {
			require.NoError(t, NewWorkflowStore(h.cs, approvalTestTenant).DeleteWorkflow(context.Background(), child.Name, child.SemanticVersion))
		},
	}
	for name, breakIt := range breaks {
		for recName, rec := range map[string]RunRecord{"trigger": triggersRunRecord, "person": personsRunRecord} {
			t.Run(name+"/"+recName, func(t *testing.T) {
				h := newBoundHarness(t)
				child := h.child(t, 1, "child-step")
				parent := h.callingParent(t, callingSteps()["workflow"])
				breakIt(t, h, child)

				got := finishedRun(t, h.start(t, parent, rec))
				assert.Equal(t, StatusFailed, got.GetStatus())
				assertCalledVersionRefused(t, got.GetError())
				assert.Empty(t, h.runsOf(t, "child"), "nothing of the child runs")
			})
		}
	}
	t.Run("grandchild revoked", func(t *testing.T) {
		h := newBoundHarness(t)
		h.publish(t, h.callee, Workflow{Name: "grandchild", Steps: []Step{delayStep("grandchild-step", time.Millisecond)}}, 1)
		h.publish(t, h.caller, Workflow{Name: "child", Steps: afterDelay(callStepTo("call-grandchild", "grandchild"))}, 1)
		parent := h.callingParent(t, callingSteps()["workflow"])
		h.revoke(h.callee)

		got := finishedRun(t, h.start(t, parent, triggersRunRecord))
		assert.Equal(t, StatusFailed, got.GetStatus())
		require.Eventually(t, func() bool {
			runs := h.runsOf(t, "child")
			return len(runs) == 1 && runs[0].GetStatus() == StatusFailed
		}, 10*time.Second, 10*time.Millisecond)
		assertCalledVersionRefused(t, h.runsOf(t, "child")[0].GetError())
		assert.Empty(t, h.runsOf(t, "grandchild"))
	})
}

// callStepTo is a workflow step named name that calls child.
func callStepTo(name, child string) Step {
	return Step{Name: name, Type: StepTypeWorkflow, WorkflowCall: &WorkflowCallConfig{WorkflowName: child}}
}

// TestBoundCalls_ResolveBoundCall: the engine resolves a call of a run whose calls are
// bound only at the bound version: exactly that version, with the bound hash; a name the
// run binds nothing for, a hash that is not the bound one and an engine without a
// version resolver are refused.
func TestBoundCalls_ResolveBoundCall(t *testing.T) {
	h := newBoundHarness(t)
	one := h.child(t, 1, "one")
	h.child(t, 2, "two")
	hashOne, err := CanonicalWorkflowHash(one)
	require.NoError(t, err)
	exact := NewStoreWorkflowVersionResolver(h.cs)
	exec := &WorkflowExecution{ID: "e1", TenantID: approvalTestTenant, callsBound: true,
		boundCalls: []WorkflowBinding{{Name: "child", Version: "1.0.0", ContentHash: hashOne}}}

	got, owner, err := resolveBoundCall(context.Background(), exec, exact, NewComposedWorkflowCheck(h.verify), "child")
	require.NoError(t, err)
	assert.Equal(t, approvalTestTenant, owner)
	assert.Equal(t, "1.0.0", got.SemanticVersion.String())
	assert.Equal(t, []Step{delayStep("one", time.Millisecond)}, got.Steps)

	_, _, err = resolveBoundCall(context.Background(), exec, exact, nil, "other")
	assert.ErrorIs(t, err, ErrCalledWorkflowNotBound, "a name with no binding")

	_, _, err = resolveBoundCall(context.Background(), exec, nil, nil, "child")
	assert.ErrorIs(t, err, ErrCalledWorkflowNotVerified, "no version resolver")

	wrongHash := &WorkflowExecution{ID: "e2", TenantID: approvalTestTenant, callsBound: true,
		boundCalls: []WorkflowBinding{{Name: "child", Version: "1.0.0", ContentHash: fmt.Sprintf("%064x", 1)}}}
	_, _, err = resolveBoundCall(context.Background(), wrongHash, exact, nil, "child")
	assert.ErrorIs(t, err, ErrCalledWorkflowNotVerified, "a hash that is not the bound one")

	other := &WorkflowExecution{ID: "e3", TenantID: approvalTestTenant, callsBound: true,
		boundCalls: []WorkflowBinding{{Name: "child", Version: "2.0.0", ContentHash: hashOne}}}
	_, _, err = resolveBoundCall(context.Background(), other, exact, nil, "child")
	assert.ErrorIs(t, err, ErrCalledWorkflowNotVerified, "the bound version's content is not the bound hash")

	// The check refuses a called version that is not the bound one even when a resolver
	// hands it over.
	check := NewComposedWorkflowCheck(h.verify)
	assert.ErrorIs(t, check(context.Background(), exec, approvalTestTenant, nil), ErrCalledWorkflowNotBound)
	two, err := NewWorkflowStore(h.cs, approvalTestTenant).GetWorkflow(context.Background(), "child", SemanticVersion{Major: 2})
	require.NoError(t, err)
	assert.ErrorIs(t, check(context.Background(), exec, approvalTestTenant, two), ErrCalledWorkflowNotVerified)
}

// TestBoundCalls_WorkerOfABoundRunCallsTheBoundVersion: a fan-out worker of a bound run
// calls at the parent's bound versions.
func TestBoundCalls_WorkerOfABoundRunCallsTheBoundVersion(t *testing.T) {
	h := newBoundHarness(t)
	h.child(t, 1, "bound-child-step")
	worker := callStepTo("call", "child")
	parent := h.publish(t, h.caller, Workflow{Name: "parent", Variables: map[string]interface{}{"items": []interface{}{"a", "b"}},
		Steps: []Step{{Name: "fan", Type: StepTypeFanOut, FanOut: &FanOutConfig{DataSource: "items", WorkerTemplate: worker}}}}, 1)
	h.child(t, 2, "newer-child-step")

	got := finishedRun(t, h.start(t, parent, triggersRunRecord))
	require.Equal(t, StatusCompleted, got.GetStatus(), got.GetError())
	children := h.runsOf(t, "child")
	require.Len(t, children, 2)
	for _, c := range children {
		assert.Equal(t, []string{"bound-child-step"}, ranSteps(c))
	}
}

// boundChain publishes w0 ... w<n-1>, each calling the next, the last calling nothing,
// and returns w0.
func (h *boundHarness) boundChain(t *testing.T, n int) *VersionedWorkflow {
	t.Helper()
	var top *VersionedWorkflow
	for i := n - 1; i >= 0; i-- {
		steps := []Step{delayStep(fmt.Sprintf("w%d-step", i), time.Millisecond)}
		if i < n-1 {
			steps = append(steps, callStepTo("call", fmt.Sprintf("w%d", i+1)))
		}
		top = h.publish(t, h.caller, Workflow{Name: fmt.Sprintf("w%d", i), Steps: steps}, 1)
	}
	return top
}

// TestBoundCalls_DepthAndCycleFailClosed: VerifyBoundWorkflows passes a chain as deep as
// the engine runs and refuses one level more; the engine refuses the same level at run
// time. A name cycle through bound versions is refused by both.
func TestBoundCalls_DepthAndCycleFailClosed(t *testing.T) {
	lookupOf := func(h *boundHarness) WorkflowBindingLookup {
		return WorkflowBindingLookup{ConfigStore: h.cs, Verify: h.verify}
	}
	t.Run("deepest allowed", func(t *testing.T) {
		h := newBoundHarness(t)
		top := h.boundChain(t, maxWorkflowNestingDepth)
		require.NoError(t, VerifyBoundWorkflows(context.Background(), approvalTestTenant, top, lookupOf(h)))
		got := finishedRun(t, h.start(t, top, triggersRunRecord))
		assert.Equal(t, StatusCompleted, got.GetStatus(), got.GetError())
	})
	t.Run("one deeper", func(t *testing.T) {
		h := newBoundHarness(t)
		top := h.boundChain(t, maxWorkflowNestingDepth+1)
		assert.ErrorIs(t, VerifyBoundWorkflows(context.Background(), approvalTestTenant, top, lookupOf(h)), ErrBoundWorkflowNotVerified)
		finishedRun(t, h.start(t, top, triggersRunRecord))
		require.Eventually(t, func() bool {
			runs := h.runsOf(t, fmt.Sprintf("w%d", maxWorkflowNestingDepth-1))
			return len(runs) == 1 && runs[0].GetStatus() == StatusFailed
		}, 10*time.Second, 10*time.Millisecond, "the deepest allowed level fails its call")
		assert.Empty(t, h.runsOf(t, fmt.Sprintf("w%d", maxWorkflowNestingDepth)), "nothing past the limit runs")
	})
	t.Run("cycle", func(t *testing.T) {
		h := newBoundHarness(t)
		// loop@1 calls nothing; helper@1 calls loop (bound to loop@1); loop@2 calls
		// helper: loop -> helper -> loop by name.
		h.publish(t, h.caller, Workflow{Name: "loop", Steps: []Step{delayStep("loop-one", time.Millisecond)}}, 1)
		h.publish(t, h.caller, Workflow{Name: "helper", Steps: []Step{callStepTo("call-loop", "loop")}}, 1)
		top := h.publish(t, h.caller, Workflow{Name: "loop", Steps: []Step{callStepTo("call-helper", "helper")}}, 2)
		assert.ErrorIs(t, VerifyBoundWorkflows(context.Background(), approvalTestTenant, top, lookupOf(h)), ErrBoundWorkflowNotVerified)
		got := finishedRun(t, h.start(t, top, RunRecord{StartedBy: triggersRunRecord.StartedBy, Authority: RunAuthorityOwner, Version: "2.0.0"}))
		assert.Equal(t, StatusFailed, got.GetStatus())
		require.Eventually(t, func() bool {
			runs := h.runsOf(t, "helper")
			return len(runs) == 1 && runs[0].GetStatus() == StatusFailed
		}, 10*time.Second, 10*time.Millisecond)
		assert.Contains(t, h.runsOf(t, "helper")[0].GetError(), "already running in this call chain")
	})
}

// TestBoundCalls_VerifyBoundWorkflows: the start check's walk passes while every bound
// version holds and refuses a child or grandchild that was revoked, changed or removed.
func TestBoundCalls_VerifyBoundWorkflows(t *testing.T) {
	setup := func(t *testing.T) (*boundHarness, *VersionedWorkflow, *VersionedWorkflow) {
		h := newBoundHarness(t)
		gc := h.publish(t, h.callee, Workflow{Name: "grandchild", Steps: []Step{delayStep("gc", time.Millisecond)}}, 1)
		h.publish(t, h.caller, Workflow{Name: "child", Steps: []Step{callStepTo("call", "grandchild")}}, 1)
		return h, h.callingParent(t, callingSteps()["workflow"]), gc
	}
	lookup := func(h *boundHarness) WorkflowBindingLookup {
		return WorkflowBindingLookup{ConfigStore: h.cs, Verify: h.verify}
	}

	h, parent, _ := setup(t)
	require.NoError(t, VerifyBoundWorkflows(context.Background(), approvalTestTenant, parent, lookup(h)))
	h.publish(t, h.callee, Workflow{Name: "grandchild", Steps: []Step{delayStep("newer", time.Millisecond)}}, 2)
	require.NoError(t, VerifyBoundWorkflows(context.Background(), approvalTestTenant, parent, lookup(h)), "a newer version changes nothing")

	for name, breakIt := range map[string]func(t *testing.T, h *boundHarness, gc *VersionedWorkflow){
		"grandchild revoked": func(_ *testing.T, h *boundHarness, _ *VersionedWorkflow) { h.revoke(h.callee) },
		"grandchild changed": func(t *testing.T, h *boundHarness, gc *VersionedWorkflow) {
			gc.Steps = []Step{delayStep("swapped", time.Millisecond)}
			h.store(t, gc)
		},
		"grandchild removed": func(t *testing.T, h *boundHarness, gc *VersionedWorkflow) {
			require.NoError(t, NewWorkflowStore(h.cs, approvalTestTenant).DeleteWorkflow(context.Background(), gc.Name, gc.SemanticVersion))
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, parent, gc := setup(t)
			breakIt(t, h, gc)
			assert.ErrorIs(t, VerifyBoundWorkflows(context.Background(), approvalTestTenant, parent, lookup(h)), ErrBoundWorkflowNotVerified)
		})
	}
	t.Run("no store", func(t *testing.T) {
		h, parent, _ := setup(t)
		assert.ErrorIs(t, VerifyBoundWorkflows(context.Background(), approvalTestTenant, parent, WorkflowBindingLookup{Verify: h.verify}), ErrBoundWorkflowsUnavailable)
	})
	t.Run("a bound version that cannot be read", func(t *testing.T) {
		h, parent, gc := setup(t)
		require.NoError(t, h.cs.StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
			Key:  &cfgconfig.ConfigKey{TenantID: approvalTestTenant, Namespace: WorkflowNamespace, Name: gc.Name, Scope: gc.SemanticVersion.String()},
			Data: []byte("{not yaml: ["), Format: cfgconfig.ConfigFormatYAML,
		}))
		err := VerifyBoundWorkflows(context.Background(), approvalTestTenant, parent, lookup(h))
		assert.ErrorIs(t, err, ErrBoundWorkflowsUnavailable, "the check could not be made")
		assert.NotErrorIs(t, err, ErrBoundWorkflowNotVerified)
	})
	t.Run("more bound versions than the total cap", func(t *testing.T) {
		// A chain of maxWorkflowNestingDepth-1 levels, each binding the same wide set of
		// leaves, passes the depth limit but reaches more than
		// maxComposedWorkflowsPerExecution bound versions in all.
		h := newBoundHarness(t)
		var leaves []Step
		for i := 0; i < 10; i++ {
			name := fmt.Sprintf("leaf%d", i)
			h.publish(t, h.callee, Workflow{Name: name, Steps: []Step{delayStep(name, time.Millisecond)}}, 1)
			leaves = append(leaves, callStepTo("call-"+name, name))
		}
		below := ""
		for level := 6; level >= 1; level-- {
			steps := slices.Clone(leaves)
			if below != "" {
				steps = append(steps, callStepTo("call-"+below, below))
			}
			below = fmt.Sprintf("level%d", level)
			h.publish(t, h.callee, Workflow{Name: below, Steps: steps}, 1)
		}
		top := h.publish(t, h.caller, Workflow{Name: "top", Steps: []Step{callStepTo("call-"+below, below)}}, 1)
		err := VerifyBoundWorkflows(context.Background(), approvalTestTenant, top, lookup(h))
		require.ErrorIs(t, err, ErrBoundWorkflowNotVerified)
		assert.Contains(t, err.Error(), fmt.Sprintf("more than %d bound workflows", maxComposedWorkflowsPerExecution))
	})
}

// TestBoundCalls_ApprovalResumeKeepsTheBoundVersions: a bound run that suspends at an
// approval gate calls, after the gate, the versions it was started with, even once the
// child has a newer published version. A checkpoint whose bindings were altered, or a
// run whose version no longer verifies when it resumes, refuses every call of the tail:
// nothing of the child runs.
func TestBoundCalls_ApprovalResumeKeepsTheBoundVersions(t *testing.T) {
	cases := map[string]struct {
		tamper func(t *testing.T, h *boundHarness, rec *business.WorkflowApproval)
		want   ExecutionStatus
	}{
		"intact": {want: StatusCompleted},
		"checkpoint bindings altered": {want: StatusFailed, tamper: func(t *testing.T, h *boundHarness, rec *business.WorkflowApproval) {
			secret, err := h.approvals.secrets.GetSecret(context.Background(), rec.CheckpointRef)
			require.NoError(t, err)
			var cp map[string]interface{}
			require.NoError(t, json.Unmarshal([]byte(secret.Value), &cp))
			bindings := cp["workflow_bindings"].([]interface{})
			bindings[0].(map[string]interface{})["version"] = "2.0.0"
			raw, err := json.Marshal(cp)
			require.NoError(t, err)
			require.NoError(t, h.approvals.secrets.StoreSecret(context.Background(), &secretsif.SecretRequest{
				Key: rec.CheckpointRef, Value: string(raw), TenantID: approvalTestTenant, CreatedBy: "test",
			}))
		}},
		"caller's signer revoked": {want: StatusFailed, tamper: func(_ *testing.T, h *boundHarness, _ *business.WorkflowApproval) {
			h.revoke(h.caller)
		}},
		"caller's version removed": {want: StatusFailed, tamper: func(t *testing.T, h *boundHarness, _ *business.WorkflowApproval) {
			require.NoError(t, NewWorkflowStore(h.cs, approvalTestTenant).DeleteWorkflow(context.Background(), "parent", SemanticVersion{Major: 1}))
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newBoundHarness(t)
			h.child(t, 1, "bound-child-step")
			parent := h.publish(t, h.caller, Workflow{Name: "parent",
				Steps: []Step{gateStep("gate", time.Hour), callStepTo("call", "child")}}, 1)
			h.child(t, 2, "newer-child-step")

			exec := finishedRun(t, h.start(t, parent, triggersRunRecord))
			require.Equal(t, StatusAwaitingApproval, exec.GetStatus(), exec.GetError())
			pending, err := h.approvals.store.ListPending(context.Background(), approvalTestTenant)
			require.NoError(t, err)
			require.Len(t, pending, 1)
			if tc.tamper != nil {
				tc.tamper(t, h, pending[0])
			}
			h.approvals.decide(pending[0], business.ApprovalStatusApproved)

			resumed, err := h.engine.ResumeFromApproval(context.Background(), approvalTestTenant, pending[0].ApprovalID)
			require.NoError(t, err)
			waitForWorkflowCompletion(t, resumed, 10*time.Second)
			assert.Equal(t, tc.want, resumed.GetStatus(), resumed.GetError())
			children := h.runsOf(t, "child")
			if tc.want == StatusFailed {
				assertCalledVersionRefused(t, resumed.GetError())
				assert.Empty(t, children, "nothing of the child runs")
				return
			}
			require.Len(t, children, 1)
			assert.Equal(t, []string{"bound-child-step"}, ranSteps(children[0]), "the bound version runs after the gate")
		})
	}
}

// TestBoundCalls_UnpublishedCallerKeepsTheRunRule: a person's run of an unpublished
// calling version calls the latest version of the name, checked when it loads, as
// before; a trigger's run of one calls nothing.
func TestBoundCalls_UnpublishedCallerKeepsTheRunRule(t *testing.T) {
	h := newBoundHarness(t)
	h.child(t, 1, "one")
	h.child(t, 2, "two")
	draft := h.store(t, versionOf(Workflow{Name: "parent", Steps: afterDelay(callStepTo("call", "child"))}, 1))

	got := finishedRun(t, h.start(t, draft, personsRunRecord))
	require.Equal(t, StatusCompleted, got.GetStatus(), got.GetError())
	require.Eventually(t, func() bool { return len(h.runsOf(t, "child")) == 1 }, 10*time.Second, 10*time.Millisecond)
	assert.Equal(t, []string{"two"}, ranSteps(h.runsOf(t, "child")[0]), "a draft's call resolves at the latest version")

	got = finishedRun(t, h.start(t, draft, triggersRunRecord))
	assert.Equal(t, StatusFailed, got.GetStatus())
	assert.Contains(t, got.GetError(), ErrCalledWorkflowNotPinned.Error())
}

// assertCalledVersionRefused requires a stored run or step error of a refused bound call
// to be the one generic sentence: a run tenant reads it (a client reads its run of a
// shared version), so it names neither the called workflow's bound version nor the reason
// (those are logged on the controller only).
func assertCalledVersionRefused(t *testing.T, stored string) {
	t.Helper()
	assert.Contains(t, stored, msgCalledVersionRefused)
	for _, detail := range []string{"1.0.0", ErrCalledWorkflowNotVerified.Error(), ErrCalledWorkflowNotBound.Error(), "revoked", "not stored"} {
		assert.NotContains(t, stored, detail, "the stored error never carries the refusal's detail")
	}
}

// TestBoundCalls_PublishedCallerThatFailsAdmissionNeverFallsBackToLatest: a published
// version that calls other workflows, whose Publication does not verify when the engine
// admits it (its signer's set-up revoked after the controller's start check, the
// verifier failing, no verifier wired, or a definition that is not the stored version),
// is refused before any step runs, in a person's run and a trigger's run alike: it never
// runs with its calls resolved at the latest version (child@2.0.0 here, published and
// verifying).
func TestBoundCalls_PublishedCallerThatFailsAdmissionNeverFallsBackToLatest(t *testing.T) {
	cases := map[string]func(t *testing.T, h *boundHarness, parent *VersionedWorkflow) Workflow{
		"signer's set-up revoked after the start check": func(_ *testing.T, h *boundHarness, parent *VersionedWorkflow) Workflow {
			h.onEngineVerify(func() error { h.revoke(h.caller); return nil })
			return parent.Workflow
		},
		"verifier error": func(_ *testing.T, h *boundHarness, parent *VersionedWorkflow) Workflow {
			h.onEngineVerify(func() error { return errors.New("signer record unavailable") })
			return parent.Workflow
		},
		"no verifier wired": func(_ *testing.T, h *boundHarness, parent *VersionedWorkflow) Workflow {
			h.engine.publicationVerifier = nil
			return parent.Workflow
		},
		"definition is not the stored version": func(_ *testing.T, _ *boundHarness, parent *VersionedWorkflow) Workflow {
			run := parent.Workflow
			run.Steps = append(CloneSteps(run.Steps), delayStep("added-step", time.Millisecond))
			return run
		},
	}
	for name, setUp := range cases {
		for recName, rec := range map[string]RunRecord{"trigger": triggersRunRecord, "person": personsRunRecord} {
			t.Run(name+"/"+recName, func(t *testing.T) {
				h := newBoundHarness(t)
				h.child(t, 1, "bound-child-step")
				parent := h.callingParent(t, callingSteps()["workflow"])
				h.child(t, 2, "latest-child-step")
				run := setUp(t, h, parent)

				exec, err := h.engine.ExecuteWorkflow(WithExecutingVersion(runRecordCtx(approvalTestTenant, rec), parent), run, nil)
				require.ErrorIs(t, err, ErrCallingVersionNotVerified)
				require.NotNil(t, exec)
				assert.Equal(t, StatusFailed, exec.GetStatus())
				assert.Empty(t, exec.GetStepResults(), "no step of the caller ran")
				assert.Empty(t, h.runsOf(t, "child"), "no version of the child runs")
			})
		}
	}
}

// TestBoundCalls_PublishedVersionADraftCallsRunsAsPublished: in a person's run of an
// unpublished version, a called version that is published runs as the published version
// it is: its script step runs under its own verified Publication, its run record names
// its version, and its own call runs at the version its Publication binds (grandchild
// 1.0.0, though 2.0.0 is published later). A called published version that no longer
// verifies is refused, and nothing of it runs.
func TestBoundCalls_PublishedVersionADraftCallsRunsAsPublished(t *testing.T) {
	setUp := func(t *testing.T) (*boundHarness, *VersionedWorkflow) {
		h := newBoundHarness(t)
		h.publish(t, h.callee, Workflow{Name: "grandchild", Steps: []Step{delayStep("bound-grandchild-step", time.Millisecond)}}, 1)
		h.publish(t, h.callee, Workflow{Name: "child", Steps: []Step{scriptStep("child-script"),
			callStepTo("call-grandchild", "grandchild")}}, 1)
		h.publish(t, h.callee, Workflow{Name: "grandchild", Steps: []Step{delayStep("latest-grandchild-step", time.Millisecond)}}, 2)
		draft := h.store(t, versionOf(Workflow{Name: "parent", Steps: afterDelay(callingSteps()["workflow"])}, 1))
		return h, draft
	}

	t.Run("runs as published", func(t *testing.T) {
		h, draft := setUp(t)
		exec := finishedRun(t, h.start(t, draft, personsRunRecord))
		require.Equal(t, StatusCompleted, exec.GetStatus(), exec.GetError())
		assert.Equal(t, int32(1), h.scripts.runs.Load(), "the child's script step ran under its own publication")
		children := h.runsOf(t, "child")
		require.Len(t, children, 1)
		require.NotNil(t, children[0].Record)
		assert.Equal(t, "1.0.0", children[0].Record.Version)
		grandchildren := h.runsOf(t, "grandchild")
		require.Len(t, grandchildren, 1)
		assert.Equal(t, []string{"bound-grandchild-step"}, ranSteps(grandchildren[0]),
			"the child's own call runs at the version its publication binds")
	})

	t.Run("refused once it no longer verifies", func(t *testing.T) {
		h, draft := setUp(t)
		h.revoke(h.callee)
		exec := finishedRun(t, h.start(t, draft, personsRunRecord))
		assert.Equal(t, StatusFailed, exec.GetStatus())
		assert.Zero(t, h.scripts.runs.Load())
		assert.Empty(t, h.runsOf(t, "child"))
		assert.Empty(t, h.runsOf(t, "grandchild"))
	})
}

// TestBoundCalls_ErrorContextIsNeverARunInput: an error workflow whose script step reads
// a run input named like a parameter the engine sets on an error workflow
// (original_workflow, error_message, ...) is refused before it starts: the failed run's
// identity and error text never become a run input of a script step.
func TestBoundCalls_ErrorContextIsNeverARunInput(t *testing.T) {
	for input := range errorContextInputs {
		t.Run(input, func(t *testing.T) {
			h := newBoundHarness(t)
			reads := Step{Name: "child-script", Type: StepTypeScript, Config: map[string]interface{}{
				"script_id": "s1", StepConfigParameterInputs: map[string]interface{}{"value": input}}}
			h.publish(t, h.callee, Workflow{Name: "child", Inputs: []InputSpec{{Name: input, Type: InputTypeString}},
				Steps: []Step{reads}}, 1)
			parent := h.callingParent(t, callingSteps()["error_workflow"])

			exec := finishedRun(t, h.start(t, parent, personsRunRecord))
			assert.Equal(t, StatusFailed, exec.GetStatus())
			assert.Contains(t, exec.GetError(), input)
			assert.Zero(t, h.scripts.runs.Load(), "the error workflow's script step never ran")
			assert.Empty(t, h.runsOf(t, "child"))
		})
	}
}

// childCallingGrandchild publishes child@1 as the callee signer: a delay step, then a
// call of grandchild, bound the way the publish route binds it.
func (h *boundHarness) childCallingGrandchild(t *testing.T) *VersionedWorkflow {
	t.Helper()
	return h.publish(t, h.callee, Workflow{Name: "child", Steps: afterDelay(callStepTo("call-grandchild", "grandchild"))}, 1)
}

// grandchild publishes grandchild@major as the callee signer, one delay step named step.
func (h *boundHarness) grandchild(t *testing.T, major int, step string) *VersionedWorkflow {
	t.Helper()
	return h.publish(t, h.callee, Workflow{Name: "grandchild", Steps: []Step{delayStep(step, time.Millisecond)}}, major)
}

// calledVersionRebinds are the ways child@1, with the same content, comes to hold a
// publication that binds other versions than the one its caller's publication fixed:
// published again, or removed, stored again and published.
func calledVersionRebinds() map[string]func(t *testing.T, h *boundHarness) {
	return map[string]func(t *testing.T, h *boundHarness){
		"published again": func(t *testing.T, h *boundHarness) { h.childCallingGrandchild(t) },
		"removed and published again": func(t *testing.T, h *boundHarness) {
			require.NoError(t, NewWorkflowStore(h.cs, approvalTestTenant).DeleteWorkflow(context.Background(), "child", SemanticVersion{Major: 1}))
			h.childCallingGrandchild(t)
		},
	}
}

// TestBoundCalls_CallerFixesTheVersionsItsCalledVersionsCall: a published caller binds
// child@1, whose publication binds grandchild@1. Once grandchild@2 is published and
// child@1 holds a publication that binds it, the caller's start check refuses and the
// engine refuses the call of the child: nothing of the child or either grandchild runs.
// Published again, the caller runs the child and then grandchild@2.
func TestBoundCalls_CallerFixesTheVersionsItsCalledVersionsCall(t *testing.T) {
	for name, rebind := range calledVersionRebinds() {
		for recName, rec := range map[string]RunRecord{"trigger": triggersRunRecord, "person": personsRunRecord} {
			t.Run(name+"/"+recName, func(t *testing.T) {
				h := newBoundHarness(t)
				lookup := WorkflowBindingLookup{ConfigStore: h.cs, Verify: h.verify}
				h.grandchild(t, 1, "bound-grandchild-step")
				h.childCallingGrandchild(t)
				parent := h.callingParent(t, callingSteps()["workflow"])
				require.Len(t, parent.Publication.WorkflowBindings, 1)
				require.NotEmpty(t, parent.Publication.WorkflowBindings[0].BindingsHash)
				require.NoError(t, VerifyBoundWorkflows(context.Background(), approvalTestTenant, parent, lookup))

				h.grandchild(t, 2, "newer-grandchild-step")
				rebind(t, h)
				assert.ErrorIs(t, VerifyBoundWorkflows(context.Background(), approvalTestTenant, parent, lookup), ErrBoundWorkflowNotVerified)

				got := finishedRun(t, h.start(t, parent, rec))
				assert.Equal(t, StatusFailed, got.GetStatus())
				assertCalledVersionRefused(t, got.GetError())
				assert.Empty(t, h.runsOf(t, "child"), "nothing of the child runs")
				assert.Empty(t, h.runsOf(t, "grandchild"), "no grandchild runs")

				parent = h.callingParent(t, callingSteps()["workflow"])
				require.NoError(t, VerifyBoundWorkflows(context.Background(), approvalTestTenant, parent, lookup))
				got = finishedRun(t, h.start(t, parent, rec))
				require.Equal(t, StatusCompleted, got.GetStatus(), got.GetError())
				require.Eventually(t, func() bool {
					runs := h.runsOf(t, "grandchild")
					return len(runs) == 1 && runs[0].GetStatus() == StatusCompleted
				}, 10*time.Second, 10*time.Millisecond, "the child ran its call")
				assert.Equal(t, []string{"newer-grandchild-step"}, ranSteps(h.runsOf(t, "grandchild")[0]))
			})
		}
	}
}

// TestBoundCalls_CallingChildBindingWithoutBindingsHash: a publication whose binding of a
// child that calls workflows carries no bindings hash is refused at start and at the
// call until it is published again; a binding of a child that calls nothing needs none.
func TestBoundCalls_CallingChildBindingWithoutBindingsHash(t *testing.T) {
	h := newBoundHarness(t)
	lookup := WorkflowBindingLookup{ConfigStore: h.cs, Verify: h.verify}
	h.grandchild(t, 1, "grandchild-step")
	h.childCallingGrandchild(t)
	parent := versionOf(Workflow{Name: "parent", Steps: afterDelay(callingSteps()["workflow"])}, 1)
	parent.Version = parent.SemanticVersion.String()
	bindings, err := ResolveWorkflowBindings(context.Background(), approvalTestTenant, parent, lookup)
	require.NoError(t, err)
	require.Len(t, bindings, 1)
	bindings[0].BindingsHash = ""
	h.caller.publishCalling(t, parent, nil, bindings)
	h.store(t, parent)

	assert.ErrorIs(t, VerifyBoundWorkflows(context.Background(), approvalTestTenant, parent, lookup), ErrBoundWorkflowNotVerified)
	got := finishedRun(t, h.start(t, parent, triggersRunRecord))
	assert.Equal(t, StatusFailed, got.GetStatus())
	assertCalledVersionRefused(t, got.GetError())
	assert.Empty(t, h.runsOf(t, "child"))
	assert.Empty(t, h.runsOf(t, "grandchild"))

	parent = h.callingParent(t, callingSteps()["workflow"])
	require.NoError(t, VerifyBoundWorkflows(context.Background(), approvalTestTenant, parent, lookup))
	got = finishedRun(t, h.start(t, parent, triggersRunRecord))
	require.Equal(t, StatusCompleted, got.GetStatus(), got.GetError())
}

// TestBoundCalls_ResolveBoundCallRequiresTheBoundBindings: the engine's bound-call load
// and the composed check refuse a called version whose own workflow bindings are not the
// ones the binding's bindings hash names, and accept the one whose are.
func TestBoundCalls_ResolveBoundCallRequiresTheBoundBindings(t *testing.T) {
	h := newBoundHarness(t)
	h.grandchild(t, 1, "grandchild-step")
	child := h.childCallingGrandchild(t)
	hash, err := CanonicalWorkflowHash(child)
	require.NoError(t, err)
	own, err := operatorpayload.WorkflowBindingsHash(child.Publication.WorkflowBindings)
	require.NoError(t, err)
	exact := NewStoreWorkflowVersionResolver(h.cs)
	check := NewComposedWorkflowCheck(h.verify)
	execWith := func(bindingsHash string) *WorkflowExecution {
		return &WorkflowExecution{ID: "e1", TenantID: approvalTestTenant, callsBound: true,
			boundCalls: []WorkflowBinding{{Name: "child", Version: "1.0.0", ContentHash: hash, BindingsHash: bindingsHash}}}
	}

	got, _, err := resolveBoundCall(context.Background(), execWith(own), exact, check, "child")
	require.NoError(t, err)
	assert.Equal(t, "1.0.0", got.SemanticVersion.String())
	require.NoError(t, check(context.Background(), execWith(own), approvalTestTenant, child))

	for name, bh := range map[string]string{"none": "", "other": fmt.Sprintf("%064x", 7)} {
		t.Run(name, func(t *testing.T) {
			_, _, err := resolveBoundCall(context.Background(), execWith(bh), exact, nil, "child")
			assert.ErrorIs(t, err, ErrCalledWorkflowNotVerified)
			assert.ErrorIs(t, check(context.Background(), execWith(bh), approvalTestTenant, child), ErrCalledWorkflowNotVerified)
		})
	}
}

// TestBoundCalls_ApprovalResumeRefusesACalledVersionThatRebinds: a bound run suspended
// at an approval gate whose called version comes to bind other versions before the run
// resumes refuses that call after the gate: nothing of the child or the grandchild runs.
func TestBoundCalls_ApprovalResumeRefusesACalledVersionThatRebinds(t *testing.T) {
	for name, rebind := range calledVersionRebinds() {
		t.Run(name, func(t *testing.T) {
			h := newBoundHarness(t)
			h.grandchild(t, 1, "bound-grandchild-step")
			h.childCallingGrandchild(t)
			parent := h.publish(t, h.caller, Workflow{Name: "parent",
				Steps: []Step{gateStep("gate", time.Hour), callStepTo("call", "child")}}, 1)

			exec := finishedRun(t, h.start(t, parent, triggersRunRecord))
			require.Equal(t, StatusAwaitingApproval, exec.GetStatus(), exec.GetError())
			pending, err := h.approvals.store.ListPending(context.Background(), approvalTestTenant)
			require.NoError(t, err)
			require.Len(t, pending, 1)
			h.grandchild(t, 2, "newer-grandchild-step")
			rebind(t, h)
			h.approvals.decide(pending[0], business.ApprovalStatusApproved)

			resumed, err := h.engine.ResumeFromApproval(context.Background(), approvalTestTenant, pending[0].ApprovalID)
			require.NoError(t, err)
			waitForWorkflowCompletion(t, resumed, 10*time.Second)
			assert.Equal(t, StatusFailed, resumed.GetStatus())
			assertCalledVersionRefused(t, resumed.GetError())
			assert.Empty(t, h.runsOf(t, "child"), "nothing of the child runs")
			assert.Empty(t, h.runsOf(t, "grandchild"), "no grandchild runs")
		})
	}
}

// TestBoundCalls_UnpublishedCallingVersionMatchesNoBinding: a binding with no bindings
// hash does not match a version that carries no publication and whose definition calls
// other workflows: it binds none of them. A version with no publication that calls
// nothing matches it.
func TestBoundCalls_UnpublishedCallingVersionMatchesNoBinding(t *testing.T) {
	h := newBoundHarness(t)
	calling := h.store(t, versionOf(Workflow{Name: "child", Steps: afterDelay(callStepTo("call-grandchild", "grandchild"))}, 1))
	leaf := h.store(t, versionOf(Workflow{Name: "leaf", Steps: []Step{delayStep("leaf-step", time.Millisecond)}}, 1))
	exact := NewStoreWorkflowVersionResolver(h.cs)
	for _, vw := range []*VersionedWorkflow{calling, leaf} {
		hash, err := CanonicalWorkflowHash(vw)
		require.NoError(t, err)
		binding := WorkflowBinding{Name: vw.Name, Version: "1.0.0", ContentHash: hash}
		exec := &WorkflowExecution{ID: "e-" + vw.Name, TenantID: approvalTestTenant, callsBound: true, boundCalls: []WorkflowBinding{binding}}
		_, _, err = resolveBoundCall(context.Background(), exec, exact, nil, vw.Name)
		if vw == calling {
			assert.ErrorIs(t, err, ErrCalledWorkflowNotVerified, "an unpublished calling version")
			assert.ErrorIs(t, matchesBinding(vw, binding), ErrCalledWorkflowNotVerified)
			continue
		}
		assert.NoError(t, err, "an unpublished version that calls nothing matches; its publication is checked apart")
	}
}

// TestBoundCalls_BoundCallIsVerifiedWithoutAComposedCheck: on an engine with no
// ComposedWorkflowCheck wired, a bound child is still verified when it starts: a bound
// child stored again with the same content and no publication, or whose signer's set-up
// was revoked, is refused, and nothing of it runs.
func TestBoundCalls_BoundCallIsVerifiedWithoutAComposedCheck(t *testing.T) {
	breaks := map[string]func(t *testing.T, h *boundHarness, child *VersionedWorkflow){
		"publication withdrawn": func(t *testing.T, h *boundHarness, child *VersionedWorkflow) {
			h.store(t, versionOf(child.Workflow, 1))
		},
		"signer's set-up revoked": func(_ *testing.T, h *boundHarness, _ *VersionedWorkflow) { h.revoke(h.callee) },
	}
	for name, breakIt := range breaks {
		for recName, rec := range map[string]RunRecord{"trigger": triggersRunRecord, "person": personsRunRecord} {
			t.Run(name+"/"+recName, func(t *testing.T) {
				h := newBoundHarness(t)
				h.engine.SetComposedWorkflowCheck(nil)
				child := h.child(t, 1, "child-step")
				parent := h.callingParent(t, callingSteps()["workflow"])
				breakIt(t, h, child)

				got := finishedRun(t, h.start(t, parent, rec))
				assert.Equal(t, StatusFailed, got.GetStatus())
				for _, c := range h.runsOf(t, "child") {
					assert.Empty(t, ranSteps(c), "no step of the child runs")
				}
			})
		}
	}
}

// TestBoundCalls_CallerFixesEveryDepth: P calls x, x calls y, y calls z. Once z@2 is
// published and y@1 is published again binding it, P's start check refuses and a run of
// P runs neither y nor z. Publishing P again alone does not move it: x still fixes the
// y it bound. Once x and then P are published again, P runs x, y and z@2.
func TestBoundCalls_CallerFixesEveryDepth(t *testing.T) {
	h := newBoundHarness(t)
	lookup := WorkflowBindingLookup{ConfigStore: h.cs, Verify: h.verify}
	publishZ := func(major int, step string) {
		h.publish(t, h.callee, Workflow{Name: "z", Steps: []Step{delayStep(step, time.Millisecond)}}, major)
	}
	publishY := func() { h.publish(t, h.callee, Workflow{Name: "y", Steps: afterDelay(callStepTo("call-z", "z"))}, 1) }
	publishX := func() { h.publish(t, h.callee, Workflow{Name: "x", Steps: afterDelay(callStepTo("call-y", "y"))}, 1) }
	publishP := func() *VersionedWorkflow {
		return h.publish(t, h.caller, Workflow{Name: "parent", Steps: afterDelay(callStepTo("call-x", "x"))}, 1)
	}
	publishZ(1, "bound-z-step")
	publishY()
	publishX()
	parent := publishP()
	require.NoError(t, VerifyBoundWorkflows(context.Background(), approvalTestTenant, parent, lookup))

	publishZ(2, "newer-z-step")
	publishY()
	assert.ErrorIs(t, VerifyBoundWorkflows(context.Background(), approvalTestTenant, parent, lookup), ErrBoundWorkflowNotVerified)
	got := finishedRun(t, h.start(t, parent, triggersRunRecord))
	assert.Equal(t, StatusFailed, got.GetStatus())
	require.Eventually(t, func() bool {
		runs := h.runsOf(t, "x")
		return len(runs) == 1 && runs[0].GetStatus() == StatusFailed
	}, 10*time.Second, 10*time.Millisecond)
	assertCalledVersionRefused(t, h.runsOf(t, "x")[0].GetError())
	assert.Empty(t, h.runsOf(t, "y"), "nothing of y runs")
	assert.Empty(t, h.runsOf(t, "z"), "no z runs")

	parent = publishP()
	assert.ErrorIs(t, VerifyBoundWorkflows(context.Background(), approvalTestTenant, parent, lookup), ErrBoundWorkflowNotVerified,
		"x still fixes the y it bound")

	publishX()
	parent = publishP()
	require.NoError(t, VerifyBoundWorkflows(context.Background(), approvalTestTenant, parent, lookup))
	got = finishedRun(t, h.start(t, parent, triggersRunRecord))
	require.Equal(t, StatusCompleted, got.GetStatus(), got.GetError())
	require.Eventually(t, func() bool {
		runs := h.runsOf(t, "z")
		return len(runs) == 1 && runs[0].GetStatus() == StatusCompleted
	}, 10*time.Second, 10*time.Millisecond)
	assert.Equal(t, []string{"newer-z-step"}, ranSteps(h.runsOf(t, "z")[0]))
}
