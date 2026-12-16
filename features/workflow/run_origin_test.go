// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// The run record carries the origin the start names (Epic #6900). The origin is never
// part of an execution read (the record's JSON), and the engine stores it beside the
// record in the execution payload; a record stored before origins were recorded names
// none, and an N-1 controller reading an N payload ignores the field.
func TestRunRecord_Origin(t *testing.T) {
	var none *RunRecord
	_, named := none.RunOrigin()
	assert.False(t, named)

	origin := business.RunOrigin{Kind: business.RunOriginTrigger, ID: "t-1", Tenant: "msp", Owner: "alice"}
	rec := &RunRecord{StartedBy: RunInitiator{Kind: RunInitiatorTrigger, ID: "t-1"}, Origin: &origin}
	out, err := json.Marshal(rec)
	require.NoError(t, err)
	assert.JSONEq(t, `{"started_by":{"kind":"trigger","id":"t-1"},"authority":""}`, string(out),
		"an execution read never shows the origin")

	stored, err := buildExecutionRecord(&WorkflowExecution{ID: "e-1", TenantID: "msp/client", Record: rec, Status: StatusRunning})
	require.NoError(t, err)
	back, err := executionFromRecord(stored)
	require.NoError(t, err)
	got, named := back.Record.RunOrigin()
	assert.True(t, named, "the execution payload keeps the origin")
	assert.Equal(t, origin, got)

	var old executionPayload
	require.NoError(t, json.Unmarshal([]byte(`{"run_record":{"started_by":{"kind":"trigger","id":"t-1"},"authority":"owner"}}`), &old))
	_, named = withStoredOrigin(old.RunRecord, old.RunOrigin).RunOrigin()
	assert.False(t, named, "an N-1 payload names no origin")
}

// originSwitch is the origin check the test hands the engine: live until revoke is
// called, then the reason. It records each tenant it was asked about.
type originSwitch struct {
	reason  atomic.Value
	fail    atomic.Bool
	mu      sync.Mutex
	calls   int
	origins []business.RunOrigin
	tenants []string
}

func (o *originSwitch) check(_ context.Context, origin business.RunOrigin, tenantID string) (string, error) {
	o.mu.Lock()
	o.calls++
	o.origins = append(o.origins, origin)
	o.tenants = append(o.tenants, tenantID)
	o.mu.Unlock()
	if o.fail.Load() {
		return "", errors.New("store unavailable")
	}
	r, _ := o.reason.Load().(string)
	return r, nil
}

func (o *originSwitch) revoke(reason string) { o.reason.Store(reason) }

// startOriginRun starts a run of a delay step (held until release) followed by a
// marker step, with rec as its run record, under the check sw.
func startOriginRun(t *testing.T, sw *originSwitch, rec *RunRecord) (*WorkflowExecution, *Engine) {
	t.Helper()
	engine := NewEngine(createTestFactory(), logging.NewNoopLogger(), nil, nil, nil, nil, nil)
	t.Cleanup(engine.Shutdown)
	engine.SetRunOriginCheck(sw.check)
	wf := Workflow{Name: "origin-run", Steps: []Step{
		{Name: "first", Type: StepTypeDelay, Delay: &DelayConfig{Duration: 300 * time.Millisecond}},
		{Name: "second", Type: StepTypeDelay, Delay: &DelayConfig{Duration: time.Millisecond}},
	}}
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, "msp/client")
	if rec != nil {
		ctx = WithRunRecord(ctx, *rec)
	}
	exec, err := runEdited(engine, ctx, wf, nil)
	require.NoError(t, err)
	return exec, engine
}

// stepRan reports whether the step named name (first or second) ran to completion. A
// step the origin check refuses records a failed result: it never ran.
func stepRan(exec *WorkflowExecution, name string) bool {
	key := map[string]string{"first": "s0", "second": "s1"}[name]
	r, ok := exec.GetStepResult(key)
	return ok && r.Status == StatusCompleted
}

// A run whose origin is revoked while a step runs does not start its next step: it
// ends cancelled, with a reason that names the code and no tenant. The check is made
// before every step with the run's recorded origin and run tenant.
func TestRunOrigin_RevokedOriginStopsTheNextStep(t *testing.T) {
	sw := &originSwitch{}
	origin := business.RunOrigin{Kind: business.RunOriginTrigger, ID: "t-1", Tenant: "msp", Owner: "alice"}
	rec := &RunRecord{StartedBy: RunInitiator{Kind: RunInitiatorTrigger, ID: "t-1"}, Origin: &origin}
	exec, _ := startOriginRun(t, sw, rec)
	require.Eventually(t, func() bool {
		sw.mu.Lock()
		defer sw.mu.Unlock()
		return sw.calls >= 1
	}, 5*time.Second, time.Millisecond, "the first step's origin check was made")
	sw.revoke("trigger_not_active")
	waitForWorkflowCompletion(t, exec, 5*time.Second)

	assert.Equal(t, StatusCancelled, exec.GetStatus())
	assert.True(t, stepRan(exec, "first"), "the step already running is not interrupted")
	assert.False(t, stepRan(exec, "second"), "the next step is not run")
	assert.Contains(t, exec.GetError(), ErrRunOriginRevoked.Error())
	assert.NotContains(t, exec.GetError(), "trigger_not_active", "a reader sees the generic reason; the code is logged")
	assert.NotContains(t, exec.GetError(), "msp", "the reason names no tenant")
	sw.mu.Lock()
	defer sw.mu.Unlock()
	assert.Equal(t, origin, sw.origins[0])
	assert.Equal(t, "msp/client", sw.tenants[0])
}

// A live origin runs every step, each one checked.
func TestRunOrigin_LiveOriginRunsEveryStep(t *testing.T) {
	sw := &originSwitch{}
	exec, _ := startOriginRun(t, sw, personRecord())
	waitForWorkflowCompletion(t, exec, 5*time.Second)
	assert.Equal(t, StatusCompleted, exec.GetStatus(), exec.GetError())
	sw.mu.Lock()
	defer sw.mu.Unlock()
	assert.Equal(t, 2, sw.calls, "one check per step")
}

// The check fails closed: a store that cannot be read, and a record whose origin is not
// known (stored before origins were recorded), stop the run before its first step.
func TestRunOrigin_UnavailableOrUnknownOriginStopsTheRun(t *testing.T) {
	t.Run("unavailable", func(t *testing.T) {
		sw := &originSwitch{}
		sw.fail.Store(true)
		exec, _ := startOriginRun(t, sw, personRecord())
		waitForWorkflowCompletion(t, exec, 5*time.Second)
		assert.Equal(t, StatusCancelled, exec.GetStatus())
		assert.False(t, stepRan(exec, "first"))
		assert.Contains(t, exec.GetError(), ErrRunOriginRevoked.Error())
	})
	t.Run("unknown", func(t *testing.T) {
		sw := &originSwitch{}
		incomplete := business.RunOrigin{Kind: business.RunOriginTrigger, ID: "t-1"}
		exec, _ := startOriginRun(t, sw, &RunRecord{StartedBy: RunInitiator{Kind: RunInitiatorTrigger, ID: "t-1"}, Origin: &incomplete})
		waitForWorkflowCompletion(t, exec, 5*time.Second)
		assert.Equal(t, StatusCancelled, exec.GetStatus())
		assert.False(t, stepRan(exec, "first"))
		assert.Contains(t, exec.GetError(), ErrRunOriginRevoked.Error())
		_, recorded := exec.GetStepResult("s0")
		assert.False(t, recorded, "a step the origin check refuses is not recorded as started")
		sw.mu.Lock()
		defer sw.mu.Unlock()
		assert.Zero(t, sw.calls, "an origin that is not known is never live: nothing to look up")
	})
}

// A run whose record names no origin (no record, as for the registration hook; a
// record stored before origins were recorded) has no origin to check.
func TestRunOrigin_RunWithoutOriginIsNotChecked(t *testing.T) {
	for name, rec := range map[string]*RunRecord{
		"no record": nil,
		"no origin": {StartedBy: RunInitiator{Kind: RunInitiatorUser, ID: "acct-1"}},
	} {
		t.Run(name, func(t *testing.T) {
			sw := &originSwitch{}
			sw.revoke("trigger_not_active")
			exec, _ := startOriginRun(t, sw, rec)
			waitForWorkflowCompletion(t, exec, 5*time.Second)
			assert.Equal(t, StatusCompleted, exec.GetStatus(), exec.GetError())
			sw.mu.Lock()
			defer sw.mu.Unlock()
			assert.Zero(t, sw.calls)
		})
	}
}

func personRecord() *RunRecord {
	return &RunRecord{StartedBy: RunInitiator{Kind: RunInitiatorUser, ID: "acct-1"},
		Origin: &business.RunOrigin{Kind: business.RunOriginPerson, ID: "acct-1"}}
}

// A controller restart while a run waits at an approval gate: the run's origin is
// stored with its checkpoint, and the engine that resumes it checks that origin before
// the steps after the gate. A revoked origin stops the run there; a live one completes.
func TestRunOrigin_RestartedRunChecksItsStoredOrigin(t *testing.T) {
	for name, reason := range map[string]string{"revoked": "owner_disabled", "live": ""} {
		t.Run(name, func(t *testing.T) {
			h := newApprovalHarness(t)
			e1 := h.engine()
			e1.SetRunOriginCheck((&originSwitch{}).check)
			origin := business.RunOrigin{Kind: business.RunOriginTrigger, ID: "t-1", Tenant: approvalTestTenant, Owner: "alice"}
			ctx := WithRunRecord(tenantCtx(), RunRecord{StartedBy: RunInitiator{Kind: RunInitiatorTrigger, ID: "t-1"}, Origin: &origin})
			wf := gatedWorkflow(time.Millisecond)
			permitEveryStep(e1)
			exec, err := e1.ExecuteWorkflow(asEdited(ctx, wf), wf, nil)
			require.NoError(t, err)
			waitForWorkflowCompletion(t, exec, 5*time.Second)
			require.Equal(t, StatusAwaitingApproval, exec.GetStatus(), exec.GetError())
			pending, err := h.store.ListPending(context.Background(), approvalTestTenant)
			require.NoError(t, err)
			require.Len(t, pending, 1)
			e1.Shutdown()

			e2 := h.engine()
			sw := &originSwitch{}
			sw.revoke(reason)
			e2.SetRunOriginCheck(sw.check)
			h.decide(pending[0], business.ApprovalStatusApproved)
			require.NoError(t, e2.RecoverApprovals(context.Background()))
			want := StatusCompleted
			if reason != "" {
				want = StatusCancelled
			}
			eventually(t, "the resumed run ends", func() bool { return execStatus(e2, exec.ID) == want })
			sw.mu.Lock()
			defer sw.mu.Unlock()
			require.NotEmpty(t, sw.origins, "the resumed run checked its origin")
			assert.Equal(t, origin, sw.origins[0], "the origin came back from the checkpoint")
			if reason != "" {
				got, err := e2.GetExecution(context.Background(), approvalTestTenant, exec.ID)
				require.NoError(t, err)
				assert.Contains(t, got.Error, ErrRunOriginRevoked.Error())
			}
		})
	}
}
