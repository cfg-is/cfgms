// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/controller/dispatcher"
	"github.com/cfgis/cfgms/features/controller/fleet"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	workflownodes "github.com/cfgis/cfgms/features/workflow/nodes"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

// Chain tests of a script step's relay scope (Epic #6900): a published one-step
// workflow version runs through the real engine, its script step queues on the
// real queue, the real dispatcher creates the relay grant from the scope decided
// at dispatch, and the real relay handler serves calls through the real router.
// A step's relay serves (script version list ∩ workflow version list) ∪ the script
// basic set, read from the pinned versions when the command is dispatched.

const scopeScriptID = "probe"

// sendSwitch is a control plane whose sends fail while fail is set, recording the
// commands it sent.
type sendSwitch struct {
	recordingControlPlane
	fail atomic.Bool
	// attempts counts every SendCommand call, failed or not: the signal that the
	// dispatcher got as far as sending.
	attempts atomic.Int64
}

func (c *sendSwitch) SendCommand(ctx context.Context, cmd *cpTypes.SignedCommand) error {
	defer c.attempts.Add(1)
	if c.fail.Load() {
		return errors.New("steward stream gone")
	}
	return c.recordingControlPlane.SendCommand(ctx, cmd)
}

// stepScopeChain is one published workflow version over a real library, queue,
// dispatcher, run manager and relay handler in tenant publishTenant.
type stepScopeChain struct {
	f      *publishFixture
	cs     cfgconfig.ConfigStore
	device string
	queue  *script.ExecutionQueue
	qstore script.QueueStore
	runs   *controllerrun.Manager
	cp     *sendSwitch
	engine *workflow.Engine
	steps  *workflownodes.ScriptStepExecutor
	d      *dispatcher.Dispatcher
	relay  *relayScopeEnv
	// conns is the registry of connected stewards the dispatcher reads each
	// steward's declared capabilities from.
	conns *registry.InMemoryRegistry
	// origin is the origin of the chain's runs: a person of publishTenant who may
	// run workflows there (Epic #6900).
	origin business.RunOrigin
}

// connectPersonRunVerified connects each steward to the chain's registry, declaring
// the floor command profile and that it verifies a person's run of a library script.
func (c *stepScopeChain) connectPersonRunVerified(t *testing.T, stewardIDs ...string) {
	t.Helper()
	for _, id := range stewardIDs {
		conn := &registry.StewardConnection{StewardID: id, Sender: relayNopSender{}, ConnectionID: "conn-" + id, ConnectedAt: time.Now()}
		require.NoError(t, c.conns.Register(conn))
		conn.SettleDeclaredCapabilities(cpTypes.FloorProfile().CommandTypes, cpTypes.SupportedSigningPayloadVersions(),
			[]string{cpTypes.FeaturePersonRunVerified})
	}
}

func newStepScopeChain(t *testing.T) *stepScopeChain {
	t.Helper()
	ctx := context.Background()
	f := newPublishFixture(t)
	c := &stepScopeChain{f: f, cs: f.handler.configStore, cp: &sendSwitch{}}
	srv := f.server
	srv.SetPrivilegeStore(c.cs)
	srv.SetTenantStore(newTestTenantStoreWithPath(map[string][]string{publishTenant: {testRootTenantID, publishTenant}}))
	srv.SetAssurancePolicyStore(newTestAssurancePolicyStore())
	c.device = registerStewardInTenant(t, srv.controllerService, publishTenant,
		map[string]string{"hostname": "scope-probe", "os": "linux"})

	db, err := sqlitefile.Open(filepath.Join(t.TempDir(), "runs.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	store := controllerrun.NewRunStoreSQL(db)
	require.NoError(t, store.Init(ctx))

	monitor := script.NewExecutionMonitor()
	c.qstore = script.NewInMemoryQueueStore()
	c.queue = script.NewExecutionQueue(monitor, time.Hour, c.qstore, f.library, time.Hour)
	t.Cleanup(c.queue.Stop)
	c.runs = controllerrun.NewManager(store, c.queue)
	srv.SetRunManager(c.runs, c.queue) // registers ContentAPIScope on the queue, as production does

	// The chain's steward is connected and declared that it verifies a person's run
	// of a library script: a person's run now reaches it with the signature.
	c.conns = registry.NewRegistry()
	c.connectPersonRunVerified(t, c.device)
	c.d, err = dispatcher.New(&dispatcher.Config{Queue: c.queue, ControlPlane: c.cp, PollInterval: 24 * time.Hour,
		SigningVersions: commands.NewCapabilityResolver(c.conns, nil, logging.NewNoopLogger()),
		Logger:          logging.NewLogger("debug")}) // real logger: a failure's output says why no grant was made
	require.NoError(t, err)
	c.d.SetGrantManager(c.runs)
	c.d.SetRunOriginChecker(srv)
	require.NoError(t, c.d.Start(ctx))
	t.Cleanup(c.d.Stop)

	steps := workflownodes.NewScriptStepExecutor(f.library, monitor)
	c.steps = steps
	steps.SetExecutionQueue(c.queue)
	steps.SetFleetQuery(fleet.NewMemoryQuery(&fleetTestStewardProvider{stewards: []fleet.StewardData{
		{ID: c.device, TenantID: publishTenant, Status: "online", LastHeartbeat: time.Now()},
	}}))
	c.engine = workflow.NewEngine(nil, logging.NewNoopLogger(), nil, nil, nil, nil, nil,
		workflow.WithScriptStepExecutor(steps),
		workflow.WithPublicationVerifier(func(ctx context.Context, vw *workflow.VersionedWorkflow) error {
			return srv.VerifyWorkflowPublication(ctx, workflow.PublicationTenant(ctx), vw)
		}),
		workflow.WithScriptRunVerifier(func(ctx context.Context, vw *workflow.VersionedWorkflow) (*workflow.ScriptRunPublication, error) {
			return srv.VerifyScriptRunWorkflow(ctx, workflow.PublicationTenant(ctx), vw)
		}),
		workflow.WithContentPermissionLookup(srv.WorkflowStepPermissions))
	t.Cleanup(c.engine.Shutdown)
	c.engine.SetRunOriginCheck(srv.RunOriginLive)

	relayCP := &recordingControlPlane{}
	handler := NewRelayHandler(relayCP, c.runs, srv.GetRouter(), nil, logging.NewNoopLogger())
	state := newRelayStewardStateOn(t, storageOf(t, srv).GetStewardStore(), c.device)
	handler.SetLockdownChecker(state.lockdown)
	handler.SetRunPermissionFilter(srv)
	handler.SetRunOriginChecker(srv)
	rec := postAccount(t, srv, testAdminPrincipal(), AccountRequest{
		Username: "chain-runner", TenantID: publishTenant, Permissions: []string{"workflow:execute"},
	})
	require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
	c.origin = business.RunOrigin{Kind: business.RunOriginPerson, ID: testAccountID(t, srv, "chain-runner")}
	c.relay = &relayScopeEnv{srv: srv, cp: relayCP, runs: c.runs, handler: handler, state: state}

	return c
}

// publishStep stores the library script (version 1.0.0) and a workflow version
// 1.0.0 whose one step runs it on the chain's device, publishes the version
// through the real ceremony and returns both. Lists are set by the caller.
func (c *stepScopeChain) publishStep(t *testing.T) (*script.VersionedScript, *workflow.VersionedWorkflow) {
	t.Helper()
	c.f.libraryScript(t, scopeScriptID, "1.0.0", "#!/bin/bash\ncfgms_api GET /api/v1/stewards\n")
	vs, err := c.f.library.GetForTenant(publishTenant, scopeScriptID, "1.0.0")
	require.NoError(t, err)
	step := publishScriptStep("probe", scopeScriptID, "1.0.0")
	step.Config["devices"] = []interface{}{c.device}
	c.f.seedSteps(t, "1.0.0", step)
	rec := c.f.publish(t, "1.0.0")
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	vw := c.f.stored(t, "1.0.0")
	require.NotNil(t, vw.Publication)
	return vs, vw
}

// run starts vw as the version being run and waits until its step has queued.
func (c *stepScopeChain) run(t *testing.T, vw *workflow.VersionedWorkflow) string {
	t.Helper()
	ctx := context.WithValue(context.Background(), ctxkeys.TenantID, publishTenant)
	ctx = workflow.WithRunRecord(ctx, workflow.RunRecord{
		StartedBy: workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: c.origin.ID},
		Authority: workflow.RunAuthorityCaller, Version: vw.SemanticVersion.String(), Origin: &c.origin,
	})
	exec, err := c.engine.ExecuteWorkflow(workflow.WithExecutingVersion(ctx, vw), vw.Workflow, nil)
	require.NoError(t, err)
	// Wait for a terminal status: an execution can be observed before its status
	// is first set, which is neither running nor pending.
	require.Eventually(t, func() bool { return exec.GetStatus().IsTerminal() },
		10*time.Second, 10*time.Millisecond)
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	queued := c.queue.PeekForDevice(c.device)
	require.Len(t, queued, 1)
	assert.Equal(t, "step", queued[0].Metadata[script.MetaPinAPIScope], "the published step pins its scope to its content")
	origin, recorded := queued[0].RunOrigin()
	assert.True(t, recorded, "the step's entry records the run's origin")
	assert.Equal(t, c.origin, origin)
	return queued[0].ExecutionID
}

// dispatch lets the dispatcher pick up the device's queued entry and waits until
// it attempted a send (sent or failed). The queue state alone is not that signal:
// the dispatcher marks the entry dispatched at dequeue, before the origin check,
// prepare, grant creation and send. A heartbeat that finds the device's slot still
// held by the previous dispatch does nothing, so it is repeated until a send is
// attempted.
func (c *stepScopeChain) dispatch(t *testing.T, execID string) {
	t.Helper()
	before := c.cp.attempts.Load()
	require.Eventually(t, func() bool {
		if c.cp.attempts.Load() > before {
			return true
		}
		if state, err := c.queue.ActiveEntryState(c.device, execID); err != nil || state != script.QueueStateDispatched {
			c.d.OnHeartbeat(c.device)
		}
		return false
	}, 5*time.Second, 10*time.Millisecond, "the dispatcher attempted to send the entry")
}

// lastScope is the required_api_scope of the last execute_script the chain sent. The
// entry can show dispatched and its grant exist before the send is recorded,
// so the command is waited for, not read once.
func (c *stepScopeChain) lastScope(t *testing.T) interface{} {
	t.Helper()
	var last *cpTypes.SignedCommand
	require.Eventually(t, func() bool {
		for _, cmd := range c.cp.SentCommands() {
			if cmd.Command.Type == cpTypes.CommandExecuteScript {
				last = cmd
			}
		}
		return last != nil
	}, 5*time.Second, 10*time.Millisecond, "an execute_script was sent")
	return last.Command.Params["required_api_scope"]
}

// relayCall sends one relay request of the step's execution and returns its status.
func (c *stepScopeChain) relayCall(t *testing.T, execID, path string) int {
	t.Helper()
	return c.relay.call(t, c.device, execID, http.MethodGet, path, "").status
}

// waitGrant waits until the execution's relay grant is live.
func (c *stepScopeChain) waitGrant(t *testing.T, execID string) *controllerrun.ExecutionGrant {
	t.Helper()
	var g *controllerrun.ExecutionGrant
	require.Eventually(t, func() bool {
		var err error
		g, err = c.runs.LookupGrant(c.device, execID)
		return err == nil
	}, 5*time.Second, 10*time.Millisecond, "the dispatcher created the relay grant")
	return g
}

func TestStepRelayScope_ServesTheIntersectionReadAtDispatch(t *testing.T) {
	c := newStepScopeChain(t)
	vs, vw := c.publishStep(t)
	setScriptPerms(t, c.cs, publishTenant, vs, "steward:list", "steward:read-scripts", "steward:read-dna")
	setWorkflowPerms(t, c.cs, publishTenant, vw, "steward:list", "steward:read-scripts")
	execID := c.run(t, vw)

	// The script's list is narrowed after the step queued: the queued run gets it.
	setScriptPerms(t, c.cs, publishTenant, vs, "steward:list", "steward:read-dna")
	c.dispatch(t, execID)

	g := c.waitGrant(t, execID)
	assert.Equal(t, []string{"steward:list"}, g.Scope, "(script list ∩ workflow list) ∪ basic set, read at dispatch")
	assert.Equal(t, publishTenant, g.TenantID)
	assert.Equal(t, []string{"steward:list"}, c.lastScope(t), "the command names the scope so the steward starts its relay")

	assert.Equal(t, http.StatusOK, c.relayCall(t, execID, "/api/v1/stewards"), "a listed item is served")
	assert.Equal(t, http.StatusForbidden, c.relayCall(t, execID, "/api/v1/runs"), "an item narrowed away after queueing is refused")
	assert.Equal(t, http.StatusForbidden, c.relayCall(t, execID, "/api/v1/stewards/"+c.device+"/dna"),
		"an item only the script lists is refused: the workflow list does not carry it")
}

// A widened list does not widen the run beyond what the lists say at dispatch.
func TestStepRelayScope_WidenedScriptListStaysBoundByTheWorkflowList(t *testing.T) {
	c := newStepScopeChain(t)
	vs, vw := c.publishStep(t)
	setScriptPerms(t, c.cs, publishTenant, vs, "steward:list")
	setWorkflowPerms(t, c.cs, publishTenant, vw, "steward:list")
	execID := c.run(t, vw)

	setScriptPerms(t, c.cs, publishTenant, vs, "steward:list", "steward:read-scripts")
	c.dispatch(t, execID)

	assert.Equal(t, []string{"steward:list"}, c.waitGrant(t, execID).Scope)
	assert.Equal(t, http.StatusForbidden, c.relayCall(t, execID, "/api/v1/runs"))
}

// Send fails -> list narrowed -> re-send: the revived grant holds the narrowed
// scope, and the removed item is refused on the relay.
func TestStepRelayScope_ResendRevivesTheGrantWithTheNarrowedList(t *testing.T) {
	c := newStepScopeChain(t)
	vs, vw := c.publishStep(t)
	setScriptPerms(t, c.cs, publishTenant, vs, "steward:list", "steward:read-scripts")
	setWorkflowPerms(t, c.cs, publishTenant, vw, "steward:list", "steward:read-scripts")
	execID := c.run(t, vw)

	c.cp.fail.Store(true)
	c.dispatch(t, execID)
	require.Eventually(t, func() bool {
		_, err := c.runs.LookupGrant(c.device, execID)
		return errors.Is(err, controllerrun.ErrGrantConsumed)
	}, 5*time.Second, 10*time.Millisecond, "the failed send ended the grant")
	assert.Equal(t, http.StatusForbidden, c.relayCall(t, execID, "/api/v1/stewards"))

	setScriptPerms(t, c.cs, publishTenant, vs, "steward:list")
	c.cp.fail.Store(false)
	n, err := c.qstore.RequeueStale(-time.Nanosecond)
	require.NoError(t, err)
	require.Equal(t, 1, n, "maintenance re-queues the entry whose send failed")
	c.dispatch(t, execID)

	g := c.waitGrant(t, execID)
	assert.Equal(t, []string{"steward:list"}, g.Scope, "the re-send revived the grant with the scope decided at the re-send")
	assert.Equal(t, http.StatusOK, c.relayCall(t, execID, "/api/v1/stewards"))
	assert.Equal(t, http.StatusForbidden, c.relayCall(t, execID, "/api/v1/runs"), "the removed item is refused")
}

// A workflow version whose list nobody set contributes only the basic set (empty
// today): the step runs with no relay.
func TestStepRelayScope_ReceivedWorkflowGetsTheBasicSet(t *testing.T) {
	require.Empty(t, ScriptBasicSet, "precondition: the basic set holds no API permission today")
	c := newStepScopeChain(t)
	vs, vw := c.publishStep(t)
	setScriptPerms(t, c.cs, publishTenant, vs, "steward:list")
	execID := c.run(t, vw)
	c.dispatch(t, execID)

	require.Eventually(t, func() bool {
		for _, cmd := range c.cp.SentCommands() {
			if cmd.Command.Type == cpTypes.CommandExecuteScript {
				return true
			}
		}
		return false
	}, 5*time.Second, 10*time.Millisecond)
	assert.Nil(t, c.lastScope(t), "no scope: the steward starts no relay")
	_, err := c.runs.LookupGrant(c.device, execID)
	assert.ErrorIs(t, err, controllerrun.ErrGrantNotFound)
	assert.Equal(t, http.StatusForbidden, c.relayCall(t, execID, "/api/v1/stewards"))
}

// storeN1Entry puts an entry as a controller before the upgrade stored it: pinned
// to the script version, not a workflow step (no step scope, no workflow version).
// meta carries the entry's scope keys.
func (c *stepScopeChain) storeN1Entry(t *testing.T, id string, vs *script.VersionedScript, meta map[string]interface{}) {
	t.Helper()
	md := map[string]interface{}{
		script.MetaPinOwnerTenant:  publishTenant,
		script.MetaPinVersion:      vs.Metadata.Version.String(),
		script.MetaPinApprovalHash: script.ScriptApprovalHash(publishTenant, vs),
		"tenant_id":                publishTenant,
	}
	for k, v := range meta {
		md[k] = v
	}
	now := time.Now()
	require.NoError(t, c.qstore.Enqueue(&script.QueueEntry{
		ExecutionID: id, DeviceID: c.device, TenantID: publishTenant, ScriptRef: scopeScriptID,
		Shell: script.ShellBash, Timeout: time.Minute, QueuedAt: now, ExpiresAt: now.Add(time.Hour),
		State: script.QueueStateQueued, ParamHash: id, Metadata: md,
	}))
}

// A stored N-1 entry that is not a workflow step has no workflow version whose
// list was checked: whatever the script version's list holds beyond the basic set,
// its relay grant holds only the basic set (Epic #6900).
func TestStoredNonStepEntryDispatch_BasicSetOnly(t *testing.T) {
	require.Empty(t, ScriptBasicSet, "precondition: the basic set holds no API permission today")
	for name, meta := range map[string]map[string]interface{}{
		"script scope entry": {script.MetaPinAPIScope: "script"},
		"WithPin entry naming the item": {
			script.MetaPinAPIAccess: true,
			"required_api_scope":    []interface{}{"steward:list"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newStepScopeChain(t)
			vs, _ := c.publishStep(t)
			setScriptPerms(t, c.cs, publishTenant, vs, "steward:list", "steward:read-scripts")
			c.storeN1Entry(t, "n1-entry", vs, meta)
			c.dispatch(t, "n1-entry")
			require.Eventually(t, func() bool {
				for _, cmd := range c.cp.SentCommands() {
					if cmd.Command.Type == cpTypes.CommandExecuteScript {
						return true
					}
				}
				return false
			}, 5*time.Second, 10*time.Millisecond, "the entry was sent")

			assert.Nil(t, c.lastScope(t), "no scope: the steward starts no relay")
			_, err := c.runs.LookupGrant(c.device, "n1-entry")
			assert.ErrorIs(t, err, controllerrun.ErrGrantNotFound, "no relay grant holds the script list")
			assert.Equal(t, http.StatusForbidden, c.relayCall(t, "n1-entry", "/api/v1/stewards"))
		})
	}
}

// A stored library entry with no pin (made by a controller between the relay's
// introduction and the pinning of every entry) that names a required_api_scope gets
// no scope at dispatch: the steward starts no relay and no grant is created.
func TestStoredUnpinnedEntryDispatch_NoScopeNoGrant(t *testing.T) {
	c := newStepScopeChain(t)
	_, _ = c.publishStep(t)
	now := time.Now()
	require.NoError(t, c.qstore.Enqueue(&script.QueueEntry{
		ExecutionID: "unpinned", DeviceID: c.device, TenantID: publishTenant, ScriptRef: scopeScriptID,
		Shell: script.ShellBash, Timeout: time.Minute, QueuedAt: now, ExpiresAt: now.Add(time.Hour),
		State: script.QueueStateQueued, ParamHash: "unpinned",
		Metadata: map[string]interface{}{"tenant_id": publishTenant, "required_api_scope": []interface{}{"steward:list"}},
	}))
	c.dispatch(t, "unpinned")
	require.Eventually(t, func() bool {
		for _, cmd := range c.cp.SentCommands() {
			if cmd.Command.Type == cpTypes.CommandExecuteScript {
				return true
			}
		}
		return false
	}, 5*time.Second, 10*time.Millisecond, "the entry was sent")
	assert.Nil(t, c.lastScope(t), "no scope: the steward starts no relay")
	_, err := c.runs.LookupGrant(c.device, "unpinned")
	assert.ErrorIs(t, err, controllerrun.ErrGrantNotFound)
	assert.Equal(t, http.StatusForbidden, c.relayCall(t, "unpinned", "/api/v1/stewards"))
}
