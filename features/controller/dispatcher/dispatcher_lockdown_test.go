// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package dispatcher

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/run"
	script "github.com/cfgis/cfgms/features/modules/stdlib/script"
	cpinterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// lockedSet is the lockdown predicate for the dispatcher tests.
type lockedSet struct {
	mu     sync.Mutex
	locked map[string]bool
	err    error
}

func (l *lockedSet) IsLockedDown(_ context.Context, id string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.err != nil {
		return true, l.err
	}
	return l.locked[id], nil
}

func (l *lockedSet) lock(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.locked[id] = true
}

// set locks id, or unlocks it.
func (l *lockedSet) set(id string, locked bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.locked[id] = locked
}

type gateAudit struct {
	mu      sync.Mutex
	allowed []string
	refused []string
}

func (g *gateAudit) CommandRefused(_ context.Context, id string, t controlplaneTypes.CommandType, _ string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.refused = append(g.refused, id+"|"+string(t))
}

func (g *gateAudit) OperatorCommandAllowed(_ context.Context, op, id string, t controlplaneTypes.CommandType) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.allowed = append(g.allowed, op+"|"+id+"|"+string(t))
}

// gatedControlPlane puts the real command gate in front of the recording control
// plane, so the dispatcher sees exactly what the gRPC provider would return.
type gatedControlPlane struct {
	*testControlPlane
	gate *cpinterfaces.LockdownGate
}

func (g *gatedControlPlane) SendCommand(ctx context.Context, cmd *controlplaneTypes.SignedCommand) error {
	if err := g.gate.Check(ctx, cmd.Command.StewardID, cmd.Command.Type); err != nil {
		return err
	}
	return g.testControlPlane.SendCommand(ctx, cmd)
}

type lockdownHarness struct {
	*actionHarness
	pred  *lockedSet
	audit *gateAudit
	logs  *logging.CapturingLogger

	library *script.TenantScriptRepository
	conns   *registry.InMemoryRegistry
	// db is the run store's database.
	db *sql.DB
	// queueStore is the queue's store, for a test that re-sends an entry.
	queueStore script.QueueStore
}

// newLockdownHarness wires a dispatcher whose control plane is gated. withPrecheck
// controls whether the dispatcher also holds the predicate (the production wiring).
func newLockdownHarness(t *testing.T, withPrecheck bool) *lockdownHarness {
	t.Helper()
	db := mustOpenMemDB(t)
	db.SetMaxOpenConns(1)
	store := run.NewRunStoreSQL(db)
	require.NoError(t, store.Init(context.Background()))

	library, err := script.NewTenantScriptRepository(pkgtesting.SetupTestStorage(t).GetConfigStore())
	require.NoError(t, err)
	queueStore := script.NewInMemoryQueueStore()
	q := script.NewExecutionQueue(script.NewExecutionMonitor(), time.Hour, queueStore, library, time.Hour)
	t.Cleanup(q.Stop)

	pred := &lockedSet{locked: map[string]bool{}}
	audit := &gateAudit{}
	inner := &testControlPlane{}
	cp := &gatedControlPlane{testControlPlane: inner, gate: cpinterfaces.NewLockdownGate(pred, audit)}

	logs := logging.NewCapturingLogger()
	// The same resolver over a real connection registry the controller hands the
	// dispatcher.
	conns := registry.NewRegistry()
	cfg := &Config{
		SigningVersions: commands.NewCapabilityResolver(conns, nil, logging.NewNoopLogger(),
			commands.WithCapabilityResolveWait(50*time.Millisecond), commands.WithCapabilitySettleWait(lockdownSettleWait)),
		Queue: q, ControlPlane: cp, Signer: testCommandSigner{}, TermSource: staticTermSource{term: testActionTerm},
		PollInterval: 24 * time.Hour, Logger: logs,
	}
	if withPrecheck {
		cfg.Lockdown = pred
	}
	d, err := New(cfg)
	require.NoError(t, err)
	manager := run.NewManager(store, q)
	manager.SetDeviceLockReleaser(d)
	d.SetRunCompletionSink(manager)
	require.NoError(t, d.Start(context.Background()))
	t.Cleanup(d.Stop)

	return &lockdownHarness{
		actionHarness: &actionHarness{cp: inner, q: q, store: store, manager: manager, d: d},
		pred:          pred, audit: audit, logs: logs, library: library, conns: conns,
		db: db, queueStore: queueStore,
	}
}

// lockdownSettleWait is the harness resolver's settle wait. A test that needs a
// connection whose settle wait is over registers it as started earlier
// (connectStartedAt) instead of waiting for it.
const lockdownSettleWait = 5 * time.Second

// connect registers a connection for device that has declared nothing yet.
func (h *lockdownHarness) connect(t *testing.T, device string) *registry.StewardConnection {
	t.Helper()
	return h.connectStartedAt(t, device, time.Now())
}

// connectStartedAt registers a connection for device, started at startedAt, that
// has declared nothing yet.
func (h *lockdownHarness) connectStartedAt(t *testing.T, device string, startedAt time.Time) *registry.StewardConnection {
	t.Helper()
	conn := &registry.StewardConnection{StewardID: device, Sender: peerSupportSender{}, ConnectionID: "conn-" + device, ConnectedAt: startedAt}
	require.NoError(t, h.conns.Register(conn))
	return conn
}

// connectDeclared registers a connection for device that declared features.
func (h *lockdownHarness) connectDeclared(t *testing.T, device string, features ...string) {
	t.Helper()
	h.connect(t, device).SettleDeclaredCapabilities(
		controlplaneTypes.FloorProfile().CommandTypes, controlplaneTypes.SupportedSigningPayloadVersions(), features)
}

// libraryPin stores a library script for tenant and returns the pin an operator run
// of its stored version carries.
func (h *lockdownHarness) libraryPin(t *testing.T, tenant, id string) run.ScriptRunPin {
	t.Helper()
	tenantLib, err := h.library.ForTenant(tenant)
	require.NoError(t, err)
	require.NoError(t, tenantLib.Create(&script.VersionedScript{
		Metadata: &script.ScriptMetadata{
			ID: id, Name: id, Version: &script.Version{Major: 1},
			Shell: script.ShellBash, Platform: []string{"linux"},
		},
		Content:   "echo library\n",
		Signature: &script.ScriptSignature{Algorithm: "rsa-sha256", Signature: "c2ln", PublicKey: "pem"},
	}))
	vs, err := tenantLib.Get(id, "1.0.0")
	require.NoError(t, err)
	return run.ScriptRunPin{
		OwnerTenant: tenant, Version: vs.Metadata.Version.String(),
		ApprovalHash: script.ScriptApprovalHash(tenant, vs), ContentHash: vs.Hash,
	}
}

func (h *lockdownHarness) trackedJob(t *testing.T, device, execID string, meta map[string]interface{}, qe *script.QueuedExecution) *run.JobRecord {
	t.Helper()
	now := time.Now().UTC()
	runID, jobID := "run-"+execID, "job-"+execID
	require.NoError(t, h.store.CreateRun(&run.RunRecord{RunID: runID, TenantID: "tenant-a", CreatedAt: now, Status: run.RunStatusRunning, JobCount: 1}))
	require.NoError(t, h.store.CreateJob(&run.JobRecord{JobID: jobID, RunID: runID, DeviceID: device, ExecutionID: execID, Status: run.JobStatusPending, CreatedAt: now}))
	if qe.Metadata == nil {
		qe.Metadata = map[string]interface{}{}
	}
	qe.Metadata["workflow_run_id"], qe.Metadata["job_id"], qe.Metadata["tenant_id"] = runID, jobID, "tenant-a"
	for k, v := range meta {
		qe.Metadata[k] = v
	}
	qe.ExecutionID = execID
	if qe.ScriptRef != "" {
		// A library script is queued only by a workflow step (Epic #6900).
		require.NoError(t, h.q.QueueStepExecution(script.NewStepCapability(), device, qe))
	} else {
		require.NoError(t, h.q.QueueExecution(device, qe))
	}
	return h.onlyJob(t, runID)
}

func inlineExec() *script.QueuedExecution {
	return &script.QueuedExecution{
		Shell: script.ShellBash, Timeout: time.Minute,
		Environment: map[string]string{"A": "b"},
		Metadata:    map[string]interface{}{"inline_script_content": "echo hi", "secret_bindings": `[{"param":"p","secret":"vault/x"}]`},
	}
}

// unpreparableExec is inlineExec pinned to a library version that does not exist:
// PrepareExecutionForDevice on it fails, so a dispatcher that prepared it before
// the lockdown check would stop at the prepare error instead of reaching the
// lockdown outcome the test asserts.
func unpreparableExec() *script.QueuedExecution {
	qe := inlineExec()
	qe.ScriptRef = "not-in-library"
	return qe.WithPin("tenant-a", "9.9.9", "unresolvable-approval-hash")
}

// execForPrecheck returns unpreparableExec when the dispatcher holds the lockdown
// predicate, so the test proves the check runs before the payload is prepared;
// without the predicate the gate refuses at send time, after prepare, by design.
func execForPrecheck(precheck bool) *script.QueuedExecution {
	if precheck {
		return unpreparableExec()
	}
	return inlineExec()
}

// The premise of execForPrecheck: on the harness's real queue and library, an
// unpreparableExec entry fails PrepareExecutionForDevice.
func TestDispatcher_Lockdown_UnpreparableExecFailsPrepare(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.trackedJob(t, "any", "exec-unprep", nil, unpreparableExec())
	entries := h.q.PeekForDevice("any")
	require.Len(t, entries, 1)
	_, err := h.q.PrepareExecutionForDevice(context.Background(), "any", "tenant-a", entries[0])
	require.Error(t, err)
}

// An operator-created run reaches a locked steward with an audit event naming the
// operator, and nothing the controller resolves goes into the payload.
func TestDispatcher_Lockdown_OperatorScriptDeliveredWithoutResolvedSecrets(t *testing.T) {
	for _, precheck := range []bool{true, false} {
		h := newLockdownHarness(t, precheck)
		h.pred.lock("locked-1")
		h.trackedJob(t, "locked-1", "exec-op", map[string]interface{}{script.MetaOperatorPrincipal: "alice"}, inlineExec())

		h.d.dispatchForDevice(context.Background(), "locked-1")

		require.Equal(t, 1, h.cp.sentCount(), "precheck=%v", precheck)
		sent := h.cp.lastSent()
		assert.Equal(t, controlplaneTypes.CommandExecuteScript, sent.Command.Type)
		if precheck { // the production wiring: the dispatcher holds the predicate
			assert.NotContains(t, sent.Command.Params, "environment", "no resolved value goes to a locked steward")
		}
		assert.Equal(t, []string{"alice|locked-1|execute_script"}, h.audit.allowed)
	}
}

// The same run on a normal steward still gets its prepared environment: the
// stripping is specific to a locked steward.
func TestDispatcher_Lockdown_NormalStewardStillGetsPreparedEnvironment(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.trackedJob(t, "normal-1", "exec-n", map[string]interface{}{script.MetaOperatorPrincipal: "alice"}, inlineExec())
	h.d.dispatchForDevice(context.Background(), "normal-1")
	require.Equal(t, 1, h.cp.sentCount())
	assert.Equal(t, map[string]string{"A": "b"}, h.cp.lastSent().Command.Params["environment"],
		"the prepared environment is the execution's own, with no API key")
	assert.Empty(t, h.audit.allowed, "only commands to a locked steward are audited as operator-allowed")
}

// A workflow or scheduled execution carries no principal: refused, nothing prepared,
// the job records "refused" (not failed-by-steward), and the entry is not re-queued.
// With the predicate the entry cannot be prepared (unpreparableExec), so the
// recorded refusal proves the refusal came before any prepare.
func TestDispatcher_Lockdown_AutomatedExecutionRefusedAndRecorded(t *testing.T) {
	for _, precheck := range []bool{true, false} {
		h := newLockdownHarness(t, precheck)
		h.pred.lock("locked-1")
		job := h.trackedJob(t, "locked-1", "exec-auto", nil, execForPrecheck(precheck))
		require.Empty(t, job.ResultCode)

		h.d.dispatchForDevice(context.Background(), "locked-1")

		assert.Zero(t, h.cp.sentCount(), "precheck=%v", precheck)
		got := h.onlyJob(t, "run-exec-auto")
		assert.Equal(t, run.ResultCodeRefused, got.ResultCode)
		assert.True(t, got.Status.IsTerminal())
		assert.Empty(t, h.q.PeekForDevice("locked-1"), "a refusal is not retried")
		assert.False(t, h.lockHeld("locked-1"))
	}
}

// An unreadable lockdown status is not a lockdown: nothing is sent, the job is not
// refused or ended, the device slot is free and the entry stays queued for re-queue.
// With the predicate the entry cannot be prepared (unpreparableExec), so the logged
// "status unavailable" proves the status was read before any prepare.
func TestDispatcher_Lockdown_LookupErrorLeavesScriptForRequeue(t *testing.T) {
	origins := map[string]map[string]interface{}{
		"operator":  {script.MetaOperatorPrincipal: "alice"},
		"automated": nil,
	}
	for _, precheck := range []bool{true, false} {
		for origin, meta := range origins {
			t.Run(fmt.Sprintf("precheck=%v/%s", precheck, origin), func(t *testing.T) {
				h := newLockdownHarness(t, precheck)
				h.pred.err = errors.New("store unavailable")
				h.trackedJob(t, "any", "exec-err", meta, execForPrecheck(precheck))

				h.d.dispatchForDevice(context.Background(), "any")

				assert.Zero(t, h.cp.sentCount())
				got := h.onlyJob(t, "run-exec-err")
				assert.NotEqual(t, run.ResultCodeRefused, got.ResultCode)
				assert.False(t, got.Status.IsTerminal())
				assert.False(t, h.lockHeld("any"))
				entries := h.q.PeekForDevice("any")
				require.Len(t, entries, 1, "the entry is not cancelled")
				assert.Equal(t, "exec-err", entries[0].ExecutionID)
				assert.Equal(t, script.QueueStateDispatched, entries[0].State)
				h.assertLoggedStatusUnavailable(t)
			})
		}
	}
}

// An unreadable lockdown status ends a steward action as failed, not refused, and
// nothing is sent.
func TestDispatcher_Lockdown_LookupErrorFailsStewardAction(t *testing.T) {
	for _, precheck := range []bool{true, false} {
		t.Run(fmt.Sprintf("precheck=%v", precheck), func(t *testing.T) {
			h := newLockdownHarness(t, precheck)
			h.pred.err = errors.New("store unavailable")
			runID, _ := h.enqueueAction(t, "any-act", "service.stop", x509ActionProof)

			h.d.dispatchForDevice(context.Background(), "any-act")

			assert.Zero(t, h.cp.sentCount())
			job := h.onlyJob(t, runID)
			assert.Equal(t, run.JobStatusFailed, job.Status)
			assert.Equal(t, run.ResultCodeFailed, job.ResultCode)
			assert.False(t, h.lockHeld("any-act"))
			assert.Empty(t, h.q.PeekForDevice("any-act"), "a failed action is not retried")
			h.assertLoggedStatusUnavailable(t)
		})
	}
}

func (h *lockdownHarness) assertLoggedStatusUnavailable(t *testing.T) {
	t.Helper()
	_, unavailable := h.logs.FindWarn("Execution not sent: lockdown status unavailable")
	assert.True(t, unavailable)
	_, lockedDown := h.logs.FindWarn("Execution refused: steward is locked down")
	assert.False(t, lockedDown, "an unreadable status is not logged as a lockdown")
}

// An execution queued while the steward was normal is refused at send time once it
// is locked, even though the dispatcher's own pre-check did not see the change.
func TestDispatcher_Lockdown_QueuedBeforeTamper_RefusedAtSend(t *testing.T) {
	h := newLockdownHarness(t, false)
	h.trackedJob(t, "s1", "exec-q", nil, inlineExec())
	h.pred.lock("s1")

	h.d.dispatchForDevice(context.Background(), "s1")

	assert.Zero(t, h.cp.sentCount())
	assert.Equal(t, run.ResultCodeRefused, h.onlyJob(t, "run-exec-q").ResultCode)
	assert.Empty(t, h.q.PeekForDevice("s1"))
}

// A library-script run starts only from a step of a workflow run (Epic #6900). It
// reaches a locked steward only when the step recorded a person as the operator
// principal (a person's run now of a script-run workflow); any other step run is
// refused.
func TestSynthesis_LibraryScriptRun_OperatorMarkOnlyFromTheStep(t *testing.T) {
	for _, tc := range []struct {
		name      string
		principal string
		sent      int
	}{
		{"a person's run now of a script-run workflow", "alice", 1},
		{"a schedule, grant, API key or other workflow run", "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newLockdownHarness(t, true)
			h.pred.lock("locked-lib")
			h.q.SetAPIScopeLookup(func(context.Context, script.APIScopeRequest) ([]string, error) {
				return []string{"runs:read"}, nil
			})
			pin := h.libraryPin(t, "tenant-a", "lib-script")
			h.connectDeclared(t, "locked-lib", controlplaneTypes.FeatureLockedLibraryRun)

			runID, err := run.StartScriptStep(context.Background(), h.manager, h.q, run.ScriptStep{
				Step: script.NewStepCapability(), Devices: []fleet.StewardResult{{ID: "locked-lib", TenantID: "tenant-a"}},
				TenantID: "tenant-a", CreatedBy: "alice", ScriptRef: "lib-script", Shell: script.ShellBash, Pin: pin,
				Workflow:          &run.WorkflowOrigin{ExecutionID: "wf-exec-1", Name: "script-run-lib-script"},
				OperatorPrincipal: tc.principal, PersonRun: signedRun("locked-lib"),
			})
			require.NoError(t, err)

			h.d.dispatchForDevice(context.Background(), "locked-lib")

			assert.Equal(t, tc.sent, h.cp.sentCount())
			if tc.sent == 0 {
				assert.Empty(t, h.audit.allowed)
				assert.Equal(t, run.ResultCodeRefused, h.onlyJob(t, runID).ResultCode, "refused by the lockdown, not stuck before it")
				return
			}
			assert.Equal(t, controlplaneTypes.CommandExecuteScript, h.cp.lastSent().Command.Type)
			assert.Equal(t, []string{"alice|locked-lib|execute_script"}, h.audit.allowed)
		})
	}
}

// A library-script entry honours its operator principal only when it is the script's
// own script-run workflow's step entry; an entry queued by the removed direct-run
// route before an upgrade (or by an older node) carries the principal without that
// shape and arrives unmarked. Inline commands keep their rule.
func TestWithExecutionOrigin_LibraryEntryNeedsTheScriptRunShape(t *testing.T) {
	h := newLockdownHarness(t, true)
	meta := func(name, scope string) map[string]interface{} {
		m := map[string]interface{}{script.MetaOperatorPrincipal: "alice", "workflow_name": name}
		if scope != "" {
			m[script.MetaPinAPIScope] = scope
		}
		return m
	}
	for _, tc := range []struct {
		name   string
		exec   *script.QueuedExecution
		marked bool
	}{
		{"step entry of the script's own workflow", &script.QueuedExecution{ScriptRef: "s1", Metadata: meta("script-run-s1", "step")}, true},
		{"another workflow", &script.QueuedExecution{ScriptRef: "s1", Metadata: meta("nightly", "step")}, false},
		{"another script's workflow", &script.QueuedExecution{ScriptRef: "s1", Metadata: meta("script-run-s2", "step")}, false},
		{"not step-scoped", &script.QueuedExecution{ScriptRef: "s1", Metadata: meta("script-run-s1", "script")}, false},
		{"legacy direct run, no workflow", &script.QueuedExecution{ScriptRef: "s1", Metadata: map[string]interface{}{script.MetaOperatorPrincipal: "alice"}}, false},
		{"inline command", &script.QueuedExecution{Metadata: map[string]interface{}{script.MetaOperatorPrincipal: "alice"}}, true},
	} {
		_, marked := cpinterfaces.OperatorOriginFrom(h.d.withExecutionOrigin(context.Background(), tc.exec))
		assert.Equal(t, tc.marked, marked, tc.name)
	}
}

// The operator-origin marker comes only from an operator-created run: a workflow
// node's queue entry has the same shape but no principal.
func TestSynthesis_WorkflowExecutionNeverStamped(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.pred.lock("locked-wf")
	// What features/workflow/nodes/script_node.go queues.
	require.NoError(t, h.q.QueueStepExecution(script.NewStepCapability(), "locked-wf", &script.QueuedExecution{
		ExecutionID: "exec-wf", ScriptRef: "lib-script", Shell: script.ShellBash,
		Metadata: map[string]interface{}{"tenant_id": "tenant-a", "workflow_run_id": "wf-1", "workflow_name": "nightly"},
	}))
	h.d.dispatchForDevice(context.Background(), "locked-wf")
	assert.Zero(t, h.cp.sentCount())
	_, marked := cpinterfaces.OperatorOriginFrom(h.d.withExecutionOrigin(context.Background(), &script.QueuedExecution{Metadata: map[string]interface{}{"workflow_run_id": "wf-1"}}))
	assert.False(t, marked)
}

// Operator-origin steward_action is delivered with an audit event; an action with
// no principal is refused and its job records refused.
func TestDispatcher_Lockdown_StewardAction(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.pred.lock("locked-act")
	runID, _ := h.enqueueAction(t, "locked-act", "service.stop", x509ActionProof)

	h.d.dispatchForDevice(context.Background(), "locked-act")

	require.Equal(t, 1, h.cp.sentCount())
	assert.Equal(t, controlplaneTypes.CommandStewardAction, h.cp.lastSent().Command.Type)
	assert.Equal(t, []string{"admin|locked-act|steward_action"}, h.audit.allowed)
	assert.Equal(t, run.JobStatusDispatched, h.onlyJob(t, runID).Status)
}

func TestDispatcher_Lockdown_StewardActionWithoutPrincipalRefused(t *testing.T) {
	h := newLockdownHarness(t, true)
	h.pred.lock("locked-act")
	runID, _ := h.enqueueAction(t, "locked-act", "service.stop", x509ActionProof)
	// Strip the principal as a non-operator creation path would leave it.
	h.dropPrincipal(t, "locked-act")

	h.d.dispatchForDevice(context.Background(), "locked-act")

	assert.Zero(t, h.cp.sentCount())
	assert.Equal(t, run.ResultCodeRefused, h.onlyJob(t, runID).ResultCode)
}

func (h *lockdownHarness) dropPrincipal(t *testing.T, device string) {
	t.Helper()
	entries := h.q.ListQueuedExecutions()[device]
	require.Len(t, entries, 1)
	for _, e := range entries {
		require.NoError(t, h.q.CancelExecution(device, e.ExecutionID))
		delete(e.Metadata, script.MetaOperatorPrincipal)
		e.State = ""
		require.NoError(t, h.q.QueueExecution(device, e))
	}
}
