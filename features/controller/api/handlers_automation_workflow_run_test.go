// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	workflownodes "github.com/cfgis/cfgms/features/workflow/nodes"
	"github.com/cfgis/cfgms/features/workflow/trigger"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

const (
	wfRunName   = "tidy-disk"
	wfRunScript = "inventory"

	// noResultWait is the fixture's default result wait. Most tests have no steward, so
	// their script step ends when this wait does.
	noResultWait = 300 * time.Millisecond
	// completedResultWait is the result wait of a test whose steward answers. The step
	// ends as soon as the result arrives, so the length costs a passing test nothing.
	completedResultWait = 30 * time.Second
)

// afterApprovalReadStore is a real config store that runs a hook once, straight after
// the first approval record is read. The evaluator reads that record while it decides, so
// the hook is "an edit lands after evaluation began and before the engine starts".
type afterApprovalReadStore struct {
	cfgconfig.ConfigStore
	mu   sync.Mutex
	hook func()
}

// AtomicLockRoot passes the store's lock directory through: an approval is written by
// an atomic update (ContentApprovalStore.StoreApprovalIfUnchanged).
func (s *afterApprovalReadStore) AtomicLockRoot() string {
	return s.ConfigStore.(cfgconfig.AtomicLockDirProvider).AtomicLockRoot()
}

func (s *afterApprovalReadStore) arm(hook func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hook = hook
}

func (s *afterApprovalReadStore) GetConfig(ctx context.Context, key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	entry, err := s.ConfigStore.GetConfig(ctx, key)
	if key != nil && key.Namespace == contentApprovalNamespace {
		s.mu.Lock()
		hook := s.hook
		s.hook = nil
		s.mu.Unlock()
		if hook != nil {
			hook()
		}
	}
	return entry, err
}

// runGuardHookStore is a real config store that runs a one-shot hook around the first
// automation-grant read made under a run binding. The restricted run guard is the only
// reader that does: the auth middleware re-reads the grant before the binding is put in
// the context, so a hook armed ahead of the start request fires on the guard's first
// call, which is the one that admits step 1. The hook is cleared before it runs, so
// whatever it calls does not re-trigger it.
//
// A grant run a trigger starts has no binding in its context (the binding goes into the
// context only on the automation routes), so none of its grant reads is run-bound: the
// trigger fixture selects every grant read with grantRead instead (see
// installRunGuardHooks) and arms with an explicit skip count.
type runGuardHookStore struct {
	cfgconfig.ConfigStore
	// counted selects the grant reads the skip count and the hooks apply to; nil is
	// runBoundGrantRead.
	counted func(context.Context, *cfgconfig.ConfigKey) bool
	mu      sync.Mutex
	before  func()
	after   func()
	// skip is how many run-bound grant reads still pass unhooked: the start check
	// (authorizeRunStart) reads the grant once before the run starts, and the hooks are
	// for the guard's reads after it.
	skip int
}

// armBefore sets a hook that runs before the guard's first grant read reaches the store.
func (s *runGuardHookStore) armBefore(hook func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.before, s.skip = hook, 1
}

// armAfter sets a hook that runs once the guard's first grant read has returned from
// the store, so the guard has already seen a valid grant.
func (s *runGuardHookStore) armAfter(hook func()) {
	s.armAfterSkipping(1, hook)
}

// armAfterSkipping sets a hook that runs once the counted grant read after the first
// skip of them has returned from the store.
func (s *runGuardHookStore) armAfterSkipping(skip int, hook func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.after, s.skip = hook, skip
}

// armStartCheck sets a hook that runs before the start check's grant read, the first
// run-bound grant read of a start.
func (s *runGuardHookStore) armStartCheck(hook func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.before, s.skip = hook, 0
}

// grantRead reports whether key is a grant read.
func grantRead(_ context.Context, key *cfgconfig.ConfigKey) bool {
	return key != nil && key.Namespace == automationGrantConfigNamespace
}

// runBoundGrantRead reports whether key is a grant read made for a run.
func runBoundGrantRead(ctx context.Context, key *cfgconfig.ConfigKey) bool {
	return grantRead(ctx, key) && automationRunFromContext(ctx) != nil
}

// counts reports whether a read is one the skip count and the hooks apply to.
func (s *runGuardHookStore) counts(ctx context.Context, key *cfgconfig.ConfigKey) bool {
	if s.counted != nil {
		return s.counted(ctx, key)
	}
	return runBoundGrantRead(ctx, key)
}

// skipped reports whether this counted grant read is one the hooks let pass (the start
// check's), and counts it.
func (s *runGuardHookStore) skipped(ctx context.Context, key *cfgconfig.ConfigKey) bool {
	if !s.counts(ctx, key) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.skip == 0 {
		return false
	}
	s.skip--
	return true
}

// take returns and clears the hook for a counted grant read, or nil for any other read.
func (s *runGuardHookStore) take(ctx context.Context, key *cfgconfig.ConfigKey, which func(*runGuardHookStore) *func()) func() {
	if !s.counts(ctx, key) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	slot := which(s)
	hook := *slot
	*slot = nil
	return hook
}

func (s *runGuardHookStore) GetConfig(ctx context.Context, key *cfgconfig.ConfigKey) (*cfgconfig.ConfigEntry, error) {
	if s.skipped(ctx, key) {
		return s.ConfigStore.GetConfig(ctx, key)
	}
	if hook := s.take(ctx, key, func(s *runGuardHookStore) *func() { return &s.before }); hook != nil {
		hook()
	}
	entry, err := s.ConfigStore.GetConfig(ctx, key)
	if hook := s.take(ctx, key, func(s *runGuardHookStore) *func() { return &s.after }); hook != nil {
		hook()
	}
	return entry, err
}

// workflowRunFixture is a real server with a real workflow engine and store, approval
// store, script library, run queue and fleet. Workflows and scripts live in the MSP
// tenant (msp-a, the grant tenant); the run tenant is client-1.
type workflowRunFixture struct {
	*scriptRunFixture
	engine   *workflow.Engine
	executor *workflownodes.ScriptStepExecutor
	trip     *afterApprovalReadStore
	raw      cfgconfig.ConfigStore
	queue2   *script.ExecutionQueue
	// recorded keeps every entry the run queue accepted. A restricted script step
	// cancels its queued command once the result wait ends, after which the queue no
	// longer lists it; the record is what persists.
	recorded *recordingQueueStore
	// beforeEngineVerify, when set, runs once before the engine's next Publication
	// verification at admission: what changes after the start check.
	beforeEngineVerify atomic.Pointer[func()]
}

// recordingQueueStore wraps a real in-memory queue store and keeps a copy of every
// entry it accepts, so a test can assert on what was enqueued after the entry has
// been cancelled and is no longer listed.
type recordingQueueStore struct {
	script.QueueStore
	mu      sync.Mutex
	entries []*script.QueueEntry
}

func (s *recordingQueueStore) Enqueue(entry *script.QueueEntry) error {
	if err := s.QueueStore.Enqueue(entry); err != nil {
		return err
	}
	clone := *entry
	if entry.Metadata != nil {
		clone.Metadata = make(map[string]interface{}, len(entry.Metadata))
		for k, v := range entry.Metadata {
			clone.Metadata[k] = v
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append(s.entries, &clone)
	return nil
}

// enqueued returns the entries accepted for a device, in enqueue order.
func (f *workflowRunFixture) enqueued(deviceID string) []*script.QueueEntry {
	f.recorded.mu.Lock()
	defer f.recorded.mu.Unlock()
	var out []*script.QueueEntry
	for _, e := range f.recorded.entries {
		if e.DeviceID == deviceID {
			out = append(out, e)
		}
	}
	return out
}

func newWorkflowRunFixture(t *testing.T) *workflowRunFixture {
	t.Helper()
	f := &workflowRunFixture{scriptRunFixture: newScriptRunFixture(t)}
	f.raw = f.cs
	f.trip = &afterApprovalReadStore{ConfigStore: f.raw}
	var err error
	f.approvals, err = NewContentApprovalStore(f.trip)
	require.NoError(t, err)
	f.srv.SetContentApprovalStore(f.approvals)

	monitor := script.NewExecutionMonitor()
	f.recorded = &recordingQueueStore{QueueStore: script.NewInMemoryQueueStore()}
	f.queue2 = script.NewExecutionQueue(monitor, 0, f.recorded, f.repo, 0)
	t.Cleanup(f.queue2.Stop)
	f.srv.SetRunManager(controllerrun.NewManager(f.runStore, f.queue2), f.queue2)

	f.executor = workflownodes.NewScriptStepExecutor(f.repo, monitor)
	f.executor.SetExecutionQueue(f.queue2)
	f.executor.SetFleetQuery(f.srv.fleetQuery)
	f.executor.SetApprover(f.srv.AutomationScriptApprover())
	f.executor.SetResultWaitTimeout(noResultWait)

	f.engine = workflow.NewEngine(workflow.NewWorkflowModuleFactory(nil, nil), logging.NewNoopLogger(), nil, nil, nil, nil, nil,
		workflow.WithScriptStepExecutor(f.executor), workflow.WithContentPermissionLookup(workflowStepPermissionsIn(f.raw)),
		workflow.WithPublicationVerifier(func(ctx context.Context, vw *workflow.VersionedWorkflow) error {
			if hook := f.beforeEngineVerify.Swap(nil); hook != nil {
				(*hook)()
			}
			return engineVerifierOf(f.srv)(ctx, vw)
		}))
	t.Cleanup(f.engine.Shutdown)
	f.srv.SetWorkflowHandler(NewWorkflowHandler(f.engine, f.trip, nil, logging.NewNoopLogger()))
	return f
}

// expectResults gives the script steps of later runs the long result wait. A test that
// needs a run to complete calls it before it starts the run.
func (f *workflowRunFixture) expectResults() {
	f.executor.SetResultWaitTimeout(completedResultWait)
}

// answerCommands is the client device's steward session until the test ends: it dequeues
// and prepares each command, and acknowledges it as completed after the given delay.
func (f *workflowRunFixture) answerCommands(t *testing.T, delay time.Duration) {
	t.Helper()
	stop := make(chan struct{})
	done := make(chan struct{})
	t.Cleanup(func() { close(stop); <-done })
	pause := func(d time.Duration) bool {
		select {
		case <-stop:
			return false
		case <-time.After(d):
			return true
		}
	}
	go func() {
		defer close(done)
		for pause(5 * time.Millisecond) {
			entries, err := f.queue2.DequeueForDevice(f.c1Steward)
			if !assert.NoError(t, err) {
				return
			}
			for _, e := range entries {
				_, err := f.queue2.PrepareExecutionForDevice(context.Background(), f.c1Steward, runClient1, e)
				assert.NoError(t, err)
				if !pause(delay) {
					return
				}
				assert.NoError(t, f.queue2.AcknowledgeCompletion(e.ExecutionID, f.c1Steward, script.QueueStateCompleted, &script.ExecutionResult{ExitCode: 0, Stdout: "ok\n"}))
			}
		}
	}()
}

// stageApprovedScriptRun publishes and approves the script and a one-step workflow that
// runs it on the client device, opens a run, and returns the run id and the script.
func (f *workflowRunFixture) stageApprovedScriptRun(t *testing.T) (string, *script.VersionedScript) {
	t.Helper()
	f.setMode(t, runMSP, ApprovalModeApprove)
	vs := f.publish(t, runMSP, wfRunScript, requestedBody, nil)
	f.approve(t, runMSP, vs)
	f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil, f.scriptStep("collect", wfRunScript, "1.0.0")))
	return f.beginOK(t, f.cred, runClient1, "ticket-1"), vs
}

// hookRunGuard rebuilds the grant store over a hooking wrapper of the same config store
// and secret store, so the grant and credential stay valid, and installs it. The run guard
// derives its run and grant reads from the server's grant store, so both go through the
// wrapper.
func (f *workflowRunFixture) hookRunGuard(t *testing.T) *runGuardHookStore {
	t.Helper()
	return installRunGuardHooks(t, f.srv, f.store, nil)
}

// installRunGuardHooks rebuilds grants over a hooking wrapper of its config store and
// secret store and installs the result on srv. counted selects the reads the hooks count
// (nil: run-bound grant reads).
func installRunGuardHooks(t *testing.T, srv *Server, grants *AutomationGrantStore, counted func(context.Context, *cfgconfig.ConfigKey) bool) *runGuardHookStore {
	t.Helper()
	hooks := &runGuardHookStore{ConfigStore: grants.configs, counted: counted}
	gs, err := NewAutomationGrantStore(hooks, grants.secrets)
	require.NoError(t, err)
	srv.SetAutomationGrantStore(gs)
	return hooks
}

func delayStep(name string, d time.Duration) workflow.Step {
	return workflow.Step{Name: name, Type: workflow.StepTypeDelay, Delay: &workflow.DelayConfig{Duration: d}}
}

func (f *workflowRunFixture) scriptStep(name, id, version string) workflow.Step {
	return workflow.Step{Name: name, Type: workflow.StepTypeScript, Config: map[string]interface{}{
		"script_id": id, "script_version": version, "devices": []interface{}{f.c1Steward},
	}}
}

func versionedWorkflow(t *testing.T, name, version string, inputs []workflow.InputSpec, steps ...workflow.Step) *workflow.VersionedWorkflow {
	t.Helper()
	sv, err := workflow.ParseSemanticVersion(version)
	require.NoError(t, err)
	return &workflow.VersionedWorkflow{
		Workflow:                 workflow.Workflow{Name: name, Version: version, Steps: steps, Inputs: inputs},
		SemanticVersion:          *sv,
		PreapprovedForAutomation: true,
	}
}

// putWorkflow writes the version into the tenant's workflow library and returns it as read
// back from the store, which is what the resolver loads.
func (f *workflowRunFixture) putWorkflow(t *testing.T, tenantID string, vw *workflow.VersionedWorkflow) *workflow.VersionedWorkflow {
	t.Helper()
	ws := workflow.NewWorkflowStore(f.raw, tenantID)
	require.NoError(t, ws.StoreWorkflow(context.Background(), vw))
	got, err := ws.GetWorkflow(context.Background(), vw.Name, vw.SemanticVersion)
	require.NoError(t, err)
	return got
}

func (f *workflowRunFixture) approveWorkflow(t *testing.T, owner string, vw *workflow.VersionedWorkflow) {
	t.Helper()
	hash, err := workflow.CanonicalWorkflowHash(vw)
	require.NoError(t, err)
	require.NoError(t, f.approvals.PutApproval(context.Background(), ContentApproval{
		TenantID: owner, Kind: LibraryKindWorkflow, ContentID: vw.Name, Version: vw.SemanticVersion.String(),
		ContentHash: WorkflowApprovalHash(owner, vw.Name, vw.SemanticVersion.String(), hash),
		ApprovedBy:  "admin", Method: ApprovalMethodApproveTap,
	}))
}

// stageApproved stores a workflow version in the MSP library, approves it under the MSP
// mode and returns it.
func (f *workflowRunFixture) stageApproved(t *testing.T, vw *workflow.VersionedWorkflow) *workflow.VersionedWorkflow {
	t.Helper()
	require.NoError(t, f.approvals.SetMode(context.Background(), runMSP, LibraryKindWorkflow, ApprovalModeApprove, "admin"))
	stored := f.putWorkflow(t, runMSP, vw)
	f.approveWorkflow(t, runMSP, stored)
	return stored
}

func (f *workflowRunFixture) workflowPath(runID, name string) string {
	return f.runPath(runID, "/workflows/"+name)
}

func (f *workflowRunFixture) start(runID, name string, body any) *httptest.ResponseRecorder {
	return f.do(http.MethodPost, f.workflowPath(runID, name), f.cred, body)
}

func (f *workflowRunFixture) startOK(t *testing.T, runID, name, version string, inputs map[string]any) AutomationWorkflowRunResponse {
	t.Helper()
	body := map[string]any{"version": version}
	if inputs != nil {
		body["inputs"] = inputs
	}
	rec := f.start(runID, name, body)
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	return dataOf[AutomationWorkflowRunResponse](t, rec)
}

// executionsOfRunTenant returns every execution the engine holds for client-1.
func (f *workflowRunFixture) executionsOfRunTenant(t *testing.T) []*workflow.WorkflowExecution {
	t.Helper()
	all, err := f.engine.ListExecutions(context.Background(), runClient1)
	require.NoError(t, err)
	return all
}

// waitStatus polls the execution until done accepts its status. Its limit is longer than
// the long result wait, so a missing result is reported by the step's own error.
func (f *workflowRunFixture) waitStatus(t *testing.T, id string, done func(workflow.ExecutionStatus) bool) *workflow.WorkflowExecution {
	t.Helper()
	var got *workflow.WorkflowExecution
	require.Eventually(t, func() bool {
		ex, err := f.engine.GetExecution(context.Background(), runClient1, id)
		if err != nil {
			return false
		}
		got = ex
		return done(ex.Status)
	}, completedResultWait+10*time.Second, 25*time.Millisecond)
	return got
}

// ranSteps lists the names of the steps the execution completed, in order.
func ranSteps(ex *workflow.WorkflowExecution) []string {
	var names []string
	for _, st := range ex.ExecutionTrace {
		if st.Status == workflow.StatusCompleted {
			names = append(names, st.StepName)
		}
	}
	return names
}

func finished(s workflow.ExecutionStatus) bool {
	return s == workflow.StatusCompleted || s == workflow.StatusFailed || s == workflow.StatusCancelled
}

func (f *workflowRunFixture) workflowAudit(t *testing.T) []*business.AuditEntry {
	return f.auditEntries(t, runClient1, automationActionWorkflowRun)
}

// [REQUIRED TEST] An approved pinned version (inherited from the MSP library) runs in
// restricted mode under the run tenant, and its execution is readable by the run, by id
// and in the run's list. The audit event names the grant, run, owner tenant, workflow,
// version and approval hash.
func TestAutomationWorkflowRun_ApprovedPinnedVersionRunsAndIsReadable(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	stored := f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil, delayStep("only-step", time.Millisecond)))
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	resp := f.startOK(t, runID, wfRunName, "1.0.0", nil)
	hash, err := workflow.CanonicalWorkflowHash(stored)
	require.NoError(t, err)
	assert.Equal(t, runMSP, resp.OwnerTenant)
	assert.Equal(t, runClient1, resp.TenantID)
	assert.Equal(t, "1.0.0", resp.Version)
	assert.Equal(t, WorkflowApprovalHash(runMSP, wfRunName, "1.0.0", hash), resp.ApprovalHash)
	require.NotEmpty(t, resp.ExecutionID)

	ex := f.waitStatus(t, resp.ExecutionID, finished)
	assert.Equal(t, workflow.StatusCompleted, ex.Status)
	assert.Equal(t, runClient1, ex.TenantID, "the execution belongs to the run tenant, not the owner tenant")

	got := f.get(f.runPath(runID, "/executions/"+resp.ExecutionID), f.cred)
	require.Equal(t, http.StatusOK, got.Code, got.Body.String())
	read := dataOf[map[string]any](t, got)
	assert.Equal(t, resp.ExecutionID, read["id"])
	assert.Equal(t, "completed", read["status"])
	assert.NotEmpty(t, read["step_results"], "the output of the execution is readable")
	assert.Contains(t, got.Body.String(), "only-step", "the trace names the step that ran")

	list := f.get(f.runPath(runID, "/executions"), f.cred)
	require.Equal(t, http.StatusOK, list.Code, list.Body.String())
	listed := dataOf[[]map[string]any](t, list)
	require.Len(t, listed, 1)
	assert.Equal(t, resp.ExecutionID, listed[0]["id"])

	events := f.workflowAudit(t)
	require.Len(t, events, 1)
	d := events[0].Details
	assert.Equal(t, business.AuditResultSuccess, events[0].Result)
	assert.Equal(t, f.grant.ID, d["grant_id"])
	assert.Equal(t, runID, d["run_id"])
	assert.Equal(t, "ticket-1", d["event_ref"])
	assert.Equal(t, runMSP, d["owner_tenant_id"], "the grant tenant")
	assert.Equal(t, runMSP, d["workflow_owner_tenant"])
	assert.Equal(t, wfRunName, d["workflow_name"])
	assert.Equal(t, "1.0.0", d["workflow_version"])
	assert.Equal(t, resp.ApprovalHash, d["approval_hash"])
	assert.Equal(t, resp.ExecutionID, d["execution_id"])
}

// [REQUIRED TEST] Omitting the version is a 400 and "latest" is not a version, so a
// grant has no way to run the latest; nothing starts. Each refusal is audited.
func TestAutomationWorkflowRun_VersionIsRequiredAndNeverLatest(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil, delayStep("s", time.Millisecond)))
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	for name, body := range map[string]any{
		"omitted":   map[string]any{},
		"empty":     map[string]any{"version": ""},
		"no body":   nil,
		"latest":    map[string]any{"version": "latest"},
		"range":     map[string]any{"version": "^1.0.0"},
		"traversal": map[string]any{"version": "../1.0.0"},
	} {
		rec := f.start(runID, wfRunName, body)
		require.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Contains(t, []string{"MISSING_VERSION", "INVALID_VERSION", "INVALID_REQUEST"}, codeOf(t, rec), name)
	}
	assert.Equal(t, "MISSING_VERSION", codeOf(t, f.start(runID, wfRunName, map[string]any{})))
	assert.Equal(t, "INVALID_VERSION", codeOf(t, f.start(runID, wfRunName, map[string]any{"version": "latest"})))
	assert.Empty(t, f.executionsOfRunTenant(t), "nothing may start")
	for _, e := range f.workflowAudit(t) {
		assert.Equal(t, business.AuditResultDenied, e.Result)
	}
	assert.NotEmpty(t, f.workflowAudit(t))
}

// [REQUIRED TEST] An edited, unpublished version is refused: the approval was for the
// earlier content, a new version has none, and an older approved version is never used
// in its place. The pending change is not run and nothing starts.
func TestAutomationWorkflowRun_EditedUnpublishedVersionIsRefused(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil, delayStep("approved-step", time.Millisecond)))
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	// The same version is edited in place: its content no longer matches the approval.
	f.putWorkflow(t, runMSP, versionedWorkflow(t, wfRunName, "1.0.0", nil, delayStep("edited-step", time.Millisecond)))
	rec := f.start(runID, wfRunName, map[string]any{"version": "1.0.0"})
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "APPROVAL_PENDING", codeOf(t, rec))

	// A new version has no approval, while 1.0.0 remains approved for its old content.
	f.putWorkflow(t, runMSP, versionedWorkflow(t, wfRunName, "1.1.0", nil, delayStep("new-step", time.Millisecond)))
	rec = f.start(runID, wfRunName, map[string]any{"version": "1.1.0"})
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "APPROVAL_PENDING", codeOf(t, rec))

	assert.Empty(t, f.executionsOfRunTenant(t), "nothing may start")
	denied := f.workflowAudit(t)
	require.Len(t, denied, 2)
	for _, e := range denied {
		assert.Equal(t, business.AuditResultDenied, e.Result)
		assert.Equal(t, "approval_pending", e.Details["reason"])
		assert.NotEmpty(t, e.Details["approval_hash"])
	}

	// An unopted version is denied, not pending, in every mode.
	noOptIn := versionedWorkflow(t, "no-opt-in", "1.0.0", nil, delayStep("s", time.Millisecond))
	noOptIn.PreapprovedForAutomation = false
	f.approveWorkflow(t, runMSP, f.putWorkflow(t, runMSP, noOptIn))
	rec = f.start(runID, "no-opt-in", map[string]any{"version": "1.0.0"})
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
	assert.Equal(t, "APPROVAL_PENDING", codeOf(t, rec))
	assert.Contains(t, rec.Body.String(), "This workflow version is not approved for automation: ")
	assert.Contains(t, rec.Body.String(), "preapproved_for_automation: true")
	assert.Empty(t, f.executionsOfRunTenant(t))
}

// [REQUIRED TEST] A workflow held by a tenant outside the run tenant's chain is not
// found, and a grant whose own tenant is the run tenant cannot see an ancestor's
// workflow: the ceiling decides, never the request.
func TestAutomationWorkflowRun_WorkflowOfAnotherTenantIsNotFound(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	require.NoError(t, f.approvals.SetMode(context.Background(), runMSP, LibraryKindWorkflow, ApprovalModeApprove, "admin"))
	for _, owner := range []string{runOther, runClient2, runSiteA} {
		require.NoError(t, f.approvals.SetMode(context.Background(), owner, LibraryKindWorkflow, ApprovalModeApprove, "admin"))
		f.approveWorkflow(t, owner, f.putWorkflow(t, owner, versionedWorkflow(t, "theirs", "1.0.0", nil, delayStep("s", time.Millisecond))))
	}
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	rec := f.start(runID, "theirs", map[string]any{"version": "1.0.0"})
	assert.Equal(t, http.StatusNotFound, rec.Code, "a sibling, a cousin and a descendant tenant: %s", rec.Body.String())
	assert.Equal(t, "WORKFLOW_NOT_FOUND", codeOf(t, rec))

	// A client-level grant has the run tenant as its ceiling: the MSP workflow is out of reach.
	f.approveWorkflow(t, runMSP, f.putWorkflow(t, runMSP, versionedWorkflow(t, "msp-owned", "1.0.0", nil, delayStep("s", time.Millisecond))))
	_, clientCred := f.newGrant(t, runClient1)
	clientRun := f.beginOK(t, clientCred, runClient1, "ticket-2")
	rec = f.do(http.MethodPost, f.workflowPath(clientRun, "msp-owned"), clientCred, map[string]any{"version": "1.0.0"})
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	rec = f.start(runID, "msp-owned", map[string]any{"version": "1.0.0"})
	assert.Equal(t, http.StatusAccepted, rec.Code, "the MSP-level grant reaches its own library: %s", rec.Body.String())

	for _, name := range []string{"a%2Fb", "a%5Cb", "a..b"} {
		rec = f.start(runID, name, map[string]any{"version": "1.0.0"})
		assert.GreaterOrEqual(t, rec.Code, 400, name)
		assert.Less(t, rec.Code, 500, name)
	}
}

// [REQUIRED TEST] The ceiling is read from the grant record, never from the request, and
// a request cannot raise it: a field, a query parameter and a header naming a higher
// tenant change nothing, and the approver resolves scripts under the ceiling it is handed.
func TestAutomationWorkflowRun_RequestCannotRaiseTheCeiling(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	f.approveWorkflow(t, runMSP, f.putWorkflow(t, runMSP, versionedWorkflow(t, "msp-owned", "1.0.0", nil, delayStep("s", time.Millisecond))))
	require.NoError(t, f.approvals.SetMode(context.Background(), runMSP, LibraryKindWorkflow, ApprovalModeApprove, "admin"))
	_, clientCred := f.newGrant(t, runClient1)
	clientRun := f.beginOK(t, clientCred, runClient1, "ticket-1")
	path := f.workflowPath(clientRun, "msp-owned")

	rec := f.do(http.MethodPost, path, clientCred, map[string]any{"version": "1.0.0", "ceiling": runMSP})
	assert.Equal(t, http.StatusBadRequest, rec.Code, "ceiling is not a request field: %s", rec.Body.String())
	rec = f.do(http.MethodPost, path, clientCred, map[string]any{"version": "1.0.0", "inputs": map[string]any{"ceiling": runMSP}})
	assert.Equal(t, http.StatusNotFound, rec.Code, "an input cannot move the ceiling either: %s", rec.Body.String())

	for _, variant := range []string{"?ceiling=" + runMSP, "?grant_tenant_id=" + runMSP, "?tenant_id=" + runMSP, "?tenant=" + runMSP} {
		rec = f.do(http.MethodPost, path+variant, clientCred, map[string]any{"version": "1.0.0"})
		assert.Contains(t, []int{http.StatusNotFound, http.StatusForbidden}, rec.Code, "%s: %s", variant, rec.Body.String())
	}
	assert.Empty(t, f.executionsOfRunTenant(t))

	// The script approver judges under the ceiling it is handed: the same MSP script is
	// invisible below it and reachable at it.
	f.setMode(t, runMSP, ApprovalModeApprove)
	vs := f.publish(t, runMSP, wfRunScript, requestedBody, nil)
	f.approve(t, runMSP, vs)
	approver := f.srv.AutomationScriptApprover()

	d, err := approver.Approve(context.Background(), runClient1, runClient1, wfRunScript, "1.0.0")
	require.NoError(t, err)
	assert.Equal(t, workflow.ScriptApprovalDenied, d.State, "a client-level ceiling cannot reach the MSP library")
	d, err = approver.Approve(context.Background(), runClient1, runMSP, wfRunScript, "1.0.0")
	require.NoError(t, err)
	assert.Equal(t, workflow.ScriptApprovalApproved, d.State)
	assert.Equal(t, runMSP, d.OwnerTenant)
	assert.Equal(t, script.ScriptApprovalHash(runMSP, vs), d.ApprovalHash)

	// An approver call that does not name a pinned script is denied, never resolved to latest.
	d, err = approver.Approve(context.Background(), runClient1, runMSP, wfRunScript, "")
	require.NoError(t, err)
	assert.Equal(t, workflow.ScriptApprovalDenied, d.State)
}

// [REQUIRED TEST] Executions started by another run are not readable, by id or in the
// list, and an unknown id answers the same 404.
func TestAutomationWorkflowRun_ExecutionsOfAnotherRunAreNotReadable(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil, delayStep("s", time.Millisecond)))
	runA := f.beginOK(t, f.cred, runClient1, "ticket-a")
	runB := f.beginOK(t, f.cred, runClient1, "ticket-b")
	_, otherCred := f.newGrant(t, runMSP)
	runOtherGrant := f.beginOK(t, otherCred, runClient1, "ticket-c")

	a := f.startOK(t, runA, wfRunName, "1.0.0", nil)
	f.waitStatus(t, a.ExecutionID, finished)

	own := f.get(f.runPath(runA, "/executions/"+a.ExecutionID), f.cred)
	require.Equal(t, http.StatusOK, own.Code, own.Body.String())

	for name, c := range map[string]struct{ run, cred string }{
		"another run of the grant": {runB, f.cred},
		"another grant":            {runOtherGrant, otherCred},
	} {
		rec := f.get(f.runPath(c.run, "/executions/"+a.ExecutionID), c.cred)
		assert.Equal(t, http.StatusNotFound, rec.Code, "%s: %s", name, rec.Body.String())
		assert.NotContains(t, rec.Body.String(), wfRunName, name)
		list := f.get(f.runPath(c.run, "/executions"), c.cred)
		require.Equal(t, http.StatusOK, list.Code, name)
		assert.Empty(t, dataOf[[]map[string]any](t, list), name)
	}
	rec := f.get(f.runPath(runA, "/executions/no-such-execution"), f.cred)
	assert.Equal(t, http.StatusNotFound, rec.Code)

	// An execution of the run tenant that no run started is not readable either.
	human, err := f.engine.ExecuteWorkflow(runTenantCtx(runClient1), versionedWorkflow(t, "human", "1.0.0", nil, delayStep("s", time.Millisecond)).Workflow, nil)
	require.NoError(t, err)
	rec = f.get(f.runPath(runA, "/executions/"+human.ID), f.cred)
	assert.Equal(t, http.StatusNotFound, rec.Code, rec.Body.String())
	list := f.get(f.runPath(runA, "/executions"), f.cred)
	assert.Len(t, dataOf[[]map[string]any](t, list), 1, "only the execution this run started")
}

func runTenantCtx(tenantID string) context.Context {
	return context.WithValue(context.Background(), ctxkeys.TenantID, tenantID)
}

// [REQUIRED TEST] Inputs are validated against the declared schema and size-capped, and
// an undeclared input is refused; a refusal names the field and never the value.
func TestAutomationWorkflowRun_InputsAreValidatedAndBounded(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", []workflow.InputSpec{
		{Name: "mode", Type: workflow.InputTypeEnum, Options: []string{"fast", "slow"}, Required: true},
		{Name: "note", Type: workflow.InputTypeString},
		{Name: "force", Type: workflow.InputTypeBool},
	}, delayStep("s", time.Millisecond)))
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")
	secretValue := "value-that-must-not-be-echoed-9d41"

	refused := map[string]struct {
		inputs map[string]any
		code   string
	}{
		"undeclared":    {map[string]any{"mode": "fast", "extra": secretValue}, "INPUT_REFUSED"},
		"bad enum":      {map[string]any{"mode": secretValue}, "INVALID_INPUTS"},
		"missing":       {map[string]any{"note": "x"}, "INVALID_INPUTS"},
		"wrong type":    {map[string]any{"mode": "fast", "force": secretValue}, "INVALID_INPUTS"},
		"oversized":     {map[string]any{"mode": "fast", "note": strings.Repeat("a", automationWorkflowInputMaxLen+1)}, "INPUT_REFUSED"},
		"reserved name": {map[string]any{"mode": "fast", "tenant_id": "msp-a"}, "INPUT_REFUSED"},
	}
	for name, c := range refused {
		rec := f.start(runID, wfRunName, map[string]any{"version": "1.0.0", "inputs": c.inputs})
		assert.Equal(t, http.StatusBadRequest, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, c.code, codeOf(t, rec), name)
		assert.NotContains(t, rec.Body.String(), secretValue, name)
	}
	tooMany := map[string]any{}
	for i := 0; i <= automationWorkflowMaxInputs; i++ {
		tooMany["k"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+strings.Repeat("y", i/26)] = "v"
	}
	rec := f.start(runID, wfRunName, map[string]any{"version": "1.0.0", "inputs": tooMany})
	assert.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
	rec = f.do(http.MethodPost, f.workflowPath(runID, wfRunName), f.cred, map[string]any{
		"version": "1.0.0", "inputs": map[string]any{"mode": "fast", "note": strings.Repeat("a", automationWorkflowBodyMaxBytes)}})
	assert.Equal(t, http.StatusBadRequest, rec.Code, "a body over the cap is refused: %s", rec.Body.String())
	assert.Empty(t, f.executionsOfRunTenant(t), "no refused request starts anything")

	f.startOK(t, runID, wfRunName, "1.0.0", map[string]any{"mode": "slow", "note": "ok", "force": true})
	require.Len(t, f.executionsOfRunTenant(t), 1)
}

// automationStops are the two ways a run is stopped from outside the workflow.
var automationStops = map[string]func(t *testing.T, f *workflowRunFixture, runID string){
	"grant revoked": func(t *testing.T, f *workflowRunFixture, _ string) {
		_, err := f.store.Revoke(context.Background(), runMSP, f.grant.ID, "admin")
		require.NoError(t, err)
	},
	"run ended": func(t *testing.T, f *workflowRunFixture, runID string) {
		rec := f.do(http.MethodPost, "/api/v1/automation/runs/"+runID+"/end", f.cred, nil)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	},
}

// [REQUIRED TEST] Revoking the grant, or ending the run, mid-execution stops the
// workflow at the next step. The stop is issued from a hook that runs straight after the
// run guard's step-1 grant read returned a valid grant, so step 1 is admitted and the
// guard call for step 2 is the first to see the stop, with no dependence on timing.
func TestAutomationWorkflowRun_RevocationOrEndStopsAtTheNextStep(t *testing.T) {
	t.Parallel()
	for name, stop := range automationStops {
		t.Run(name, func(t *testing.T) {
			f := newWorkflowRunFixture(t)
			f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil,
				delayStep("slow-step", time.Millisecond), delayStep("after-stop", time.Millisecond)))
			runID := f.beginOK(t, f.cred, runClient1, "ticket-1")
			hooks := f.hookRunGuard(t)

			stopped := false
			hooks.armAfter(func() {
				stopped = true
				stop(t, f, runID)
			})
			resp := f.startOK(t, runID, wfRunName, "1.0.0", nil)

			ex := f.waitStatus(t, resp.ExecutionID, finished)
			assert.True(t, stopped, "the stop was issued after step 1's guard read")
			assert.Equal(t, workflow.StatusCancelled, ex.Status)
			assert.Contains(t, ex.Error, "run guard")
			assert.Equal(t, []string{"slow-step"}, ranSteps(ex), "the step after the stop never ran")
		})
	}
}

// [REQUIRED TEST] The run guard is consulted before the first step too: a revocation that
// lands before step 1's guard grant read runs no step at all. The hook fires before that
// read, after the guard's run read, so it can only reach the guard through the grant; an
// end would be seen by the guard's next call, not this one.
func TestAutomationWorkflowRun_StopBeforeFirstStep(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil,
		delayStep("slow-step", time.Millisecond), delayStep("after-stop", time.Millisecond)))
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")
	hooks := f.hookRunGuard(t)

	stopped := false
	hooks.armBefore(func() {
		stopped = true
		automationStops["grant revoked"](t, f, runID)
	})
	resp := f.startOK(t, runID, wfRunName, "1.0.0", nil)

	ex := f.waitStatus(t, resp.ExecutionID, finished)
	assert.True(t, stopped, "the revocation was issued before step 1's guard grant read")
	assert.Equal(t, workflow.StatusCancelled, ex.Status)
	assert.Contains(t, ex.Error, "run guard")
	assert.Empty(t, ranSteps(ex), "no step ran")
}

// [REQUIRED TEST] An edit that lands between evaluation and engine start cannot run the
// edited version: the object that was evaluated is the object that runs.
func TestAutomationWorkflowRun_EditAfterEvaluationCannotRun(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil, delayStep("original-step", time.Millisecond)))
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	var edited bool
	f.trip.arm(func() {
		edited = true
		f.putWorkflow(t, runMSP, versionedWorkflow(t, wfRunName, "1.0.0", nil, delayStep("edited-step", time.Millisecond)))
	})
	resp := f.startOK(t, runID, wfRunName, "1.0.0", nil)
	require.True(t, edited, "the edit landed after the approval was read")

	ex := f.waitStatus(t, resp.ExecutionID, finished)
	assert.Equal(t, workflow.StatusCompleted, ex.Status)
	assert.Equal(t, []string{"original-step"}, ranSteps(ex), "the evaluated content ran and the edited content did not")

	// The edit itself is then judged on its own: it is not approved.
	rec := f.start(runID, wfRunName, map[string]any{"version": "1.0.0"})
	assert.Equal(t, http.StatusConflict, rec.Code, rec.Body.String())
}

// [REQUIRED TEST] A grant-started run acts with its content's permission list, like any
// other trigger: a version whose list allows a step kind the former grant-only allowlist
// refused starts, a version whose list does not allow it is refused 403 STEP_NOT_PERMITTED,
// and the run stays bound to its grant whatever the body asks.
func TestAutomationWorkflowRun_ExecutionFollowsTheContentList(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil, delayStep("s", time.Millisecond)))
	writes := f.putWorkflow(t, runMSP, versionedWorkflow(t, "writes", "1.0.0", nil,
		workflow.Step{Name: "write", Type: workflow.StepTypeTask, Module: "file"}))
	f.approveWorkflow(t, runMSP, writes)
	reaches := f.putWorkflow(t, runMSP, versionedWorkflow(t, "reaches-out", "1.0.0", nil,
		workflow.Step{Name: "call", Type: workflow.StepTypeHTTP}))
	f.approveWorkflow(t, runMSP, reaches)
	received := f.putWorkflow(t, runMSP, versionedWorkflow(t, "received", "1.0.0", nil,
		workflow.Step{Name: "write", Type: workflow.StepTypeTask, Module: "file"}))
	f.approveWorkflow(t, runMSP, received)
	// The list allows a module run and nothing else.
	setWorkflowPerms(t, f.raw, runMSP, writes, "workflow:run-module")
	setWorkflowPerms(t, f.raw, runMSP, reaches, "workflow:run-module")
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	for _, extra := range []string{"restricted", "unrestricted", "mode", "variables", "grant_id", "run_id", "tenant_id"} {
		rec := f.start(runID, wfRunName, map[string]any{"version": "1.0.0", extra: false})
		assert.Contains(t, []int{http.StatusBadRequest, http.StatusForbidden}, rec.Code, "%s: %s", extra, rec.Body.String())
	}
	assert.Empty(t, f.executionsOfRunTenant(t))

	// A step kind the former allowlist refused starts when the list allows it.
	resp := f.startOK(t, runID, "writes", "1.0.0", nil)
	assert.NotEmpty(t, resp.ExecutionID)
	f.waitStatus(t, resp.ExecutionID, finished)

	// A step the list does not allow is refused, as it is for a scheduled run; so is a
	// version no person set a list on.
	for _, name := range []string{"reaches-out", "received"} {
		rec := f.start(runID, name, map[string]any{"version": "1.0.0"})
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s: %s", name, rec.Body.String())
		assert.Equal(t, "STEP_NOT_PERMITTED", codeOf(t, rec), name)
	}
	for _, ex := range f.executionsOfRunTenant(t) {
		if ex.WorkflowName != "writes" {
			assert.Equal(t, workflow.StatusFailed, ex.Status, "a refused workflow only leaves a failed record: %s", ex.WorkflowName)
		}
	}
	require.NotEmpty(t, f.workflowAudit(t))

	// A script step runs only in a grant-bound execution; the plain engine path refuses
	// it, so reaching one through this route proves the run is bound to its grant.
	f.setMode(t, runMSP, ApprovalModeApprove)
	vs := f.publish(t, runMSP, wfRunScript, requestedBody, nil)
	f.approve(t, runMSP, vs)
	f.approveWorkflow(t, runMSP, f.putWorkflow(t, runMSP, versionedWorkflow(t, "with-script", "1.0.0", nil, f.scriptStep("collect", wfRunScript, "1.0.0"))))
	_, err := f.engine.ExecuteWorkflow(runTenantCtx(runClient1), versionedWorkflow(t, "with-script", "1.0.0", nil, f.scriptStep("collect", wfRunScript, "1.0.0")).Workflow, nil)
	require.ErrorIs(t, err, workflow.ErrScriptStepNotRestricted)
	resp = f.startOK(t, runID, "with-script", "1.0.0", nil)
	assert.NotEmpty(t, resp.ExecutionID)
	f.waitStatus(t, resp.ExecutionID, finished)
	f.assertPinnedEntry(t, runID, vs)
}

// [REQUIRED TEST] Approving a workflow does not approve its scripts: a script step that
// resolves to an MSP-owned script runs only if that script is itself approved under the
// MSP owner's mode. An unapproved script queues nothing and is recorded as pending for
// the owner; once approved, the step queues the pinned version.
func TestAutomationWorkflowRun_ScriptStepNeedsItsOwnApproval(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	f.setMode(t, runMSP, ApprovalModeApprove)
	vs := f.publish(t, runMSP, wfRunScript, requestedBody, nil)
	f.approveWorkflow(t, runMSP, f.putWorkflow(t, runMSP, versionedWorkflow(t, wfRunName, "1.0.0", nil, f.scriptStep("collect", wfRunScript, "1.0.0"))))
	require.NoError(t, f.approvals.SetMode(context.Background(), runMSP, LibraryKindWorkflow, ApprovalModeApprove, "admin"))
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	first := f.startOK(t, runID, wfRunName, "1.0.0", nil)
	ex := f.waitStatus(t, first.ExecutionID, finished)
	assert.Equal(t, workflow.StatusFailed, ex.Status, "the workflow is approved, the script is not")
	assert.Contains(t, ex.Error, "pending approval")
	assert.Zero(t, f.queue2.GetTotalQueueDepth(), "nothing was queued")

	f.approve(t, runMSP, vs)
	second := f.startOK(t, runID, wfRunName, "1.0.0", nil)
	f.waitStatus(t, second.ExecutionID, finished)
	f.assertPinnedEntry(t, runID, vs)
}

// assertPinnedEntry asserts the run queued exactly one command for the client device and
// that it carries the pinned script version and the run guard.
func (f *workflowRunFixture) assertPinnedEntry(t *testing.T, runID string, vs *script.VersionedScript) {
	t.Helper()
	recorded := f.enqueued(f.c1Steward)
	require.Len(t, recorded, 1)
	meta := recorded[0].Metadata
	assert.Equal(t, runMSP, meta[script.MetaPinOwnerTenant])
	assert.Equal(t, "1.0.0", meta[script.MetaPinVersion])
	assert.Equal(t, script.ScriptApprovalHash(runMSP, vs), meta[script.MetaPinApprovalHash])
	assert.Equal(t, runID, meta[script.MetaGuardRunID], "the queued command dies with the run")
}

// [REQUIRED TEST] The restricted run cancels its queued command when the result wait
// ends, so the device queue no longer lists it. The recorded entry is the evidence that
// outlives that cancellation; this pins down why the queue itself cannot be asserted on.
func TestAutomationWorkflowRun_ScriptStepQueueEntryIsCancelledAfterResultWait(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	f.setMode(t, runMSP, ApprovalModeApprove)
	vs := f.publish(t, runMSP, wfRunScript, requestedBody, nil)
	f.approve(t, runMSP, vs)
	f.approveWorkflow(t, runMSP, f.putWorkflow(t, runMSP, versionedWorkflow(t, wfRunName, "1.0.0", nil, f.scriptStep("collect", wfRunScript, "1.0.0"))))
	require.NoError(t, f.approvals.SetMode(context.Background(), runMSP, LibraryKindWorkflow, ApprovalModeApprove, "admin"))
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	resp := f.startOK(t, runID, wfRunName, "1.0.0", nil)
	ex := f.waitStatus(t, resp.ExecutionID, finished)
	assert.Equal(t, workflow.StatusFailed, ex.Status)
	assert.Contains(t, ex.Error, "timed out waiting for script results")

	f.assertPinnedEntry(t, runID, vs)
	assert.Empty(t, f.queue2.PeekForDevice(f.c1Steward), "the result-wait timeout cancelled the queued command")
}

// The routes are admitted by method and template and nothing else is: the human execute
// and read routes stay closed to a grant principal, and an unwired engine answers 503.
func TestAutomationWorkflowRun_RoutesAreAdmittedAndGuarded(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil, delayStep("s", time.Millisecond)))
	runID := f.beginOK(t, f.cred, runClient1, "ticket-1")

	assert.True(t, automationRouteAllowed(http.MethodPost, automationWorkflowRunTemplate))
	assert.True(t, automationRouteAllowed(http.MethodGet, automationExecutionsTemplate))
	assert.True(t, automationRouteAllowed(http.MethodGet, automationExecutionGetTemplate))
	assert.False(t, automationRouteAllowed(http.MethodGet, automationWorkflowRunTemplate))
	assert.False(t, automationRouteAllowed(http.MethodDelete, automationExecutionGetTemplate))

	for _, c := range []struct{ method, path string }{
		{http.MethodPost, "/api/v1/workflows/" + wfRunName + "/execute"},
		{http.MethodGet, "/api/v1/workflows/" + wfRunName + "/executions"},
		{http.MethodPost, "/api/v1/workflows/" + wfRunName + "/executions/x/cancel"},
	} {
		rec := f.do(c.method, c.path, f.cred, map[string]any{"version": "1.0.0"})
		assert.Equal(t, http.StatusForbidden, rec.Code, "%s %s: %s", c.method, c.path, rec.Body.String())
		assert.Equal(t, "AUTOMATION_ROUTE_DENIED", codeOf(t, rec), "%s %s", c.method, c.path)
	}
	assert.Empty(t, f.executionsOfRunTenant(t))

	f.srv.SetWorkflowHandler(nil)
	rec := f.start(runID, wfRunName, map[string]any{"version": "1.0.0"})
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, http.StatusServiceUnavailable, f.get(f.runPath(runID, "/executions"), f.cred).Code)
	assert.Equal(t, http.StatusServiceUnavailable, f.get(f.runPath(runID, "/executions/x"), f.cred).Code)
}

// A restricted script step's result output records the library version its queued
// command is pinned to and the library content hash of that object, and the run's
// execution read returns both.
func TestAutomationWorkflowRun_ScriptStepOutputRecordsPinnedVersionAndHash(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	runID, vs := f.stageApprovedScriptRun(t)
	require.NotEmpty(t, vs.Hash)
	f.expectResults()
	f.answerCommands(t, 0)

	resp := f.startOK(t, runID, wfRunName, "1.0.0", nil)
	ex := f.waitStatus(t, resp.ExecutionID, finished)
	require.Equal(t, workflow.StatusCompleted, ex.Status, ex.Error)

	got := f.get(f.runPath(runID, "/executions/"+resp.ExecutionID), f.cred)
	require.Equal(t, http.StatusOK, got.Code, got.Body.String())
	read := dataOf[map[string]any](t, got)
	steps, ok := read["step_results"].(map[string]any)
	require.True(t, ok, got.Body.String())
	require.Len(t, steps, 1)
	for _, v := range steps {
		out, ok := v.(map[string]any)["output"].(map[string]any)
		require.True(t, ok, got.Body.String())
		assert.Equal(t, "1.0.0", out["script_version"])
		assert.Equal(t, vs.Hash, out["script_hash"])
		assert.NotEqual(t, script.ScriptApprovalHash(runMSP, vs), out["script_hash"])
	}
}

// [REQUIRED TEST] A run whose steward answers later than the fixture's default result wait
// still completes: a test that expects a result does not race that wait.
func TestAutomationWorkflowRun_ScriptStepCompletesWhenResultArrivesAfterShortWait(t *testing.T) {
	t.Parallel()
	const answerAfter = time.Second
	require.Greater(t, answerAfter, noResultWait)
	f := newWorkflowRunFixture(t)
	runID, vs := f.stageApprovedScriptRun(t)
	f.expectResults()
	f.answerCommands(t, answerAfter)

	resp := f.startOK(t, runID, wfRunName, "1.0.0", nil)
	ex := f.waitStatus(t, resp.ExecutionID, finished)
	require.Equal(t, workflow.StatusCompleted, ex.Status, ex.Error)
	f.assertPinnedEntry(t, runID, vs)
}

func TestStartGrantRun_RecordsArtifactOnGivenStoreAfterGrantStoreCleared(t *testing.T) {
	t.Parallel()
	f := newWorkflowRunFixture(t)
	stored := f.stageApproved(t, versionedWorkflow(t, wfRunName, "1.0.0", nil, delayStep("only-step", time.Millisecond)))
	ctx := context.Background()

	rs := f.srv.automationRunStore()
	require.NotNil(t, rs)
	run, err := rs.Begin(ctx, f.grant, runClient1, "test", "ticket-1")
	require.NoError(t, err)

	saved := f.srv.AutomationGrantStore()
	t.Cleanup(func() { f.srv.SetAutomationGrantStore(saved) })
	f.srv.SetAutomationGrantStore(nil)
	require.Nil(t, f.srv.automationRunStore(), "the server no longer has a run store")

	exec, err := f.srv.startGrantRun(ctx, f.engine, rs, run, stored.Workflow, workflow.RunRecord{
		StartedBy:   workflow.RunInitiator{Kind: workflow.RunInitiatorAutomationGrant, ID: run.GrantID},
		Authority:   workflow.RunAuthorityGrant,
		Version:     stored.SemanticVersion.String(),
		OwnerTenant: runMSP,
	}, nil)
	require.NoError(t, err)
	require.NotNil(t, exec)

	// The run guard fails closed without the grant store; wait so no work outlives the test.
	f.waitStatus(t, exec.ID, finished)

	has, err := rs.HasArtifact(ctx, run.ID, automationArtifactKindExecution, exec.ID)
	require.NoError(t, err)
	assert.True(t, has, "the execution is recorded on the run store that opened the run")
}

// [REQUIRED TEST] The run guard rebuilt for a grant-bound run that resumes after an
// approval gate is the start's guard: it passes while the automation run is open and its
// grant valid, and refuses once the grant is revoked or the run has ended, so a tail
// resumed after either stops at its first step. It cannot be built without the stores.
func TestAutomationWorkflowRun_ResumeGuardFollowsTheRunAndTheGrant(t *testing.T) {
	t.Parallel()
	for name, stop := range automationStops {
		t.Run(name, func(t *testing.T) {
			f := newWorkflowRunFixture(t)
			runID := f.beginOK(t, f.cred, runClient1, "ticket-1")
			run := workflow.RestrictedRun{RunID: runID, GrantID: f.grant.ID, Ceiling: runMSP}

			guard, err := f.srv.ResumeRunGuard(context.Background(), run, runClient1)
			require.NoError(t, err)
			require.NoError(t, guard(context.Background()), "open run, valid grant")

			stop(t, f, runID)
			require.Error(t, guard(context.Background()), "the stop reaches a run suspended at a gate")
		})
	}

	t.Run("expired run", func(t *testing.T) {
		f := newWorkflowRunFixture(t)
		runID := f.beginOK(t, f.cred, runClient1, "ticket-1")
		guard, err := f.srv.ResumeRunGuard(context.Background(), workflow.RestrictedRun{RunID: runID, GrantID: f.grant.ID, Ceiling: runMSP}, runClient1)
		require.NoError(t, err)
		f.store.now = func() time.Time { return time.Now().Add(MaxAutomationRunLifetime + time.Minute) }
		require.Error(t, guard(context.Background()), "a tail resumed after the run's lifetime is stopped")
	})

	t.Run("run of another grant", func(t *testing.T) {
		f := newWorkflowRunFixture(t)
		runID := f.beginOK(t, f.cred, runClient1, "ticket-1")
		guard, err := f.srv.ResumeRunGuard(context.Background(), workflow.RestrictedRun{RunID: runID, GrantID: "another-grant", Ceiling: runMSP}, runClient1)
		require.Error(t, err, "a checkpoint naming another grant's run is refused")
		require.Nil(t, guard)
	})

	t.Run("run of another tenant or ceiling", func(t *testing.T) {
		f := newWorkflowRunFixture(t)
		runID := f.beginOK(t, f.cred, runClient1, "ticket-1")
		run := workflow.RestrictedRun{RunID: runID, GrantID: f.grant.ID, Ceiling: runMSP}
		_, err := f.srv.ResumeRunGuard(context.Background(), run, "another-tenant")
		require.Error(t, err, "the approval's tenant must be the run's tenant")
		run.Ceiling = "another-ceiling"
		_, err = f.srv.ResumeRunGuard(context.Background(), run, runClient1)
		require.Error(t, err, "the checkpoint's ceiling must be the run's grant tenant")
	})

	t.Run("stores not wired", func(t *testing.T) {
		srv := setupTestServer(t)
		_, err := srv.ResumeRunGuard(context.Background(), workflow.RestrictedRun{RunID: "r", GrantID: "g"}, "t")
		require.Error(t, err)
	})
}

// [REQUIRED TEST] A trigger-started grant run that suspends at an approval gate keeps its
// run binding open (the tail resumes under it, until MaxAutomationRunLifetime); a run that
// reaches a terminal status ends it.
func TestTriggerGrantRun_BindingEndsOnATerminalStatusNotAtASuspend(t *testing.T) {
	for name, tc := range map[string]struct {
		status workflow.ExecutionStatus
		ended  bool
	}{
		"awaiting approval": {workflow.StatusAwaitingApproval, false},
		"completed":         {workflow.StatusCompleted, true},
		"failed":            {workflow.StatusFailed, true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWorkflowRunFixture(t)
			runID := f.beginOK(t, f.cred, runClient1, "ticket-1")
			store := f.srv.automationRunStore()
			run, err := store.Get(context.Background(), runMSP, runID)
			require.NoError(t, err)

			exec := &workflow.WorkflowExecution{Done: make(chan struct{})}
			exec.SetStatus(tc.status)
			g := &grantFireStarter{s: f.srv, trig: &trigger.Trigger{ID: "t1"}}
			g.endRunWhenDone(context.Background(), store, run, exec)
			close(exec.Done)

			isOpen := func() bool {
				got, err := store.Get(context.Background(), runMSP, runID)
				require.NoError(t, err)
				return got.Open(time.Now())
			}
			if tc.ended {
				require.Eventually(t, func() bool { return !isOpen() }, 5*time.Second, 10*time.Millisecond)
				return
			}
			time.Sleep(200 * time.Millisecond)
			assert.True(t, isOpen(), "a suspended run keeps its binding")
		})
	}
}
