// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package nodes

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/storage/sqlitefile"
)

// Run now of a library script (Epic #6900): the script's one-step workflow, built
// from a script version a person published, runs through the real engine; its script
// step reads the targets and parameter values from the run inputs and starts a
// script run through the same function a direct run uses (controllerrun.StartScriptStep),
// over a real run store and the real queue.

const otherTenantDevice = "dev-other"

type runStepFixture struct {
	*restrictedFixture
	publisher *testPublisher
	runs      *controllerrun.Manager
	engine    *workflow.Engine
	executor  *ScriptStepExecutor
	// published is whether a person published the script version with a tap: the
	// controller's decision (api.Server.scriptVersionPublished, tested with real
	// accounts in the api package) that the engine's script-run verifier reports.
	published atomic.Bool
}

func newRunStepFixture(t *testing.T, wireRuns bool, extra ...fleet.StewardData) *runStepFixture {
	t.Helper()
	f := &runStepFixture{restrictedFixture: newRestrictedFixture(t), publisher: newTestPublisher(t)}
	f.publisher.library = f.repo
	f.published.Store(true)
	db, err := sqlitefile.Open(filepath.Join(t.TempDir(), "runs.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	store := controllerrun.NewRunStoreSQL(db)
	require.NoError(t, store.Init(context.Background()))
	f.runs = controllerrun.NewManager(store, f.queue)

	stewards := append([]fleet.StewardData{{ID: otherTenantDevice, TenantID: "other-client", Status: "online", LastHeartbeat: time.Now()}}, extra...)
	for id, attrs := range twoSiteDevices() {
		attrs["os"] = "linux"
		stewards = append(stewards, fleet.StewardData{ID: id, TenantID: rsRunTenant, Status: "online", LastHeartbeat: time.Now(), DNAAttributes: attrs})
	}
	e := NewScriptStepExecutor(f.repo, f.monitor)
	e.SetExecutionQueue(f.queue)
	e.SetFleetQuery(fleet.NewMemoryQuery(&testStewardProvider{stewards: stewards}))
	if wireRuns {
		e.SetRunManager(f.runs)
	}
	f.engine = workflow.NewEngine(nil, logging.NewNoopLogger(), nil, nil, nil, nil, nil,
		workflow.WithScriptStepExecutor(e), workflow.WithPublicationVerifier(f.publisher.verifier()),
		workflow.WithScriptRunVerifier(f.scriptRunVerifier))
	t.Cleanup(f.engine.Shutdown)
	f.executor = e
	return f
}

// scriptRunVerifier is the engine's script-run verifier as the controller wires it
// (api.Server.VerifyScriptRunWorkflow): it reads the script version the workflow name
// and version name from the owner tenant's real library, builds its one-step
// workflow and binds the version's approval hash, while a person published it.
func (f *runStepFixture) scriptRunVerifier(ctx context.Context, vw *workflow.VersionedWorkflow) (*workflow.ScriptRunPublication, error) {
	if !f.published.Load() {
		return nil, errors.New("the script version is not published")
	}
	owner := workflow.PublicationTenant(ctx)
	lib, err := f.repo.ForTenant(owner)
	if err != nil {
		return nil, err
	}
	vs, err := lib.Get(strings.TrimPrefix(vw.Name, workflow.ScriptRunWorkflowPrefix), vw.Version)
	if err != nil {
		return nil, err
	}
	built, err := workflow.BuildScriptRunWorkflow(owner, vs)
	if err != nil {
		return nil, err
	}
	hash, err := workflow.CanonicalWorkflowHash(built)
	if err != nil {
		return nil, err
	}
	return &workflow.ScriptRunPublication{ContentHash: hash, Bindings: []workflow.ScriptBinding{{
		ScriptID: vs.Metadata.ID, ScriptVersion: vs.Metadata.Version.String(), ApprovalHash: script.ScriptApprovalHash(owner, vs)}}}, nil
}

// publishedRunWorkflow stores the script with a DNA-bound and a plain parameter and
// returns its one-step workflow; the fixture reports the script version published.
func (f *runStepFixture) publishedRunWorkflow(t *testing.T) *workflow.VersionedWorkflow {
	t.Helper()
	vs := f.put(t, rsRunTenant, "inventory", "echo ok\n", siteParam(true),
		script.ScriptParameter{Name: "zone", Type: "string", Required: true})
	vw, err := workflow.BuildScriptRunWorkflow(rsRunTenant, vs)
	require.NoError(t, err)
	return vw
}

func (f *runStepFixture) start(vw *workflow.VersionedWorkflow, inputs map[string]interface{}) (*workflow.WorkflowExecution, error) {
	ctx := workflow.WithRunRecord(workflow.WithExecutingVersion(tenantCtx(), vw), workflow.RunRecord{
		StartedBy: workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: "alice"},
		Authority: workflow.RunAuthorityCaller, Version: vw.SemanticVersion.String(),
	})
	return f.engine.ExecuteWorkflow(ctx, vw.Workflow, inputs)
}

func (f *runStepFixture) assertNothingStarted(t *testing.T) {
	t.Helper()
	assert.Zero(t, f.queued(), "nothing was queued")
	runs, err := f.runs.ListRuns(context.Background(), rsRunTenant, 10, 0)
	require.NoError(t, err)
	assert.Empty(t, runs, "no run was created")
}

func TestRunStep_RunNowStartsOneRunWithAJobPerTargetedDevice(t *testing.T) {
	f := newRunStepFixture(t, true)
	vw := f.publishedRunWorkflow(t)

	exec, err := f.start(vw, map[string]interface{}{"targets": "all", "param_zone": "eu"})
	require.NoError(t, err)
	waitExecution(t, exec)
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())

	out := publishedStepOutput(t, exec, "s0")
	runID, _ := out["run_id"].(string)
	require.NotEmpty(t, runID, "the step output names the run")
	assert.Equal(t, runID, exec.GetVariables()["run_id"], "the execution exposes the run id")
	assert.Equal(t, "1.0.0", out["script_version"])

	rec, err := f.runs.GetRun(context.Background(), runID)
	require.NoError(t, err)
	assert.Equal(t, exec.ID, rec.WorkflowExecutionID)
	assert.Equal(t, vw.Name, rec.WorkflowName)
	assert.Equal(t, rsRunTenant, rec.TenantID)
	assert.Equal(t, "alice", rec.CreatedBy)
	assert.Equal(t, 2, rec.JobCount)

	jobs, err := f.runs.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	require.Len(t, jobs, 2)
	jobByDevice := map[string]string{}
	for _, j := range jobs {
		jobByDevice[j.DeviceID] = j.JobID
	}
	for device, site := range map[string]string{paramDeviceA: "site-a", paramDeviceB: "site-b"} {
		peek := f.queue.PeekForDevice(device)
		require.Len(t, peek, 1)
		md := peek[0].Metadata
		assert.Equal(t, map[string]string{"site": site, "zone": "eu"}, peek[0].Parameters,
			"the literal input and the DNA-bound value of this device")
		assert.Equal(t, runID, md["workflow_run_id"])
		assert.Equal(t, jobByDevice[device], md["job_id"])
		assert.Equal(t, exec.ID, md["workflow_execution_id"])
		assert.Equal(t, "step", md[script.MetaPinAPIScope])
		assert.Equal(t, rsRunTenant, md[script.MetaPinOwnerTenant])
		assert.Equal(t, "1.0.0", md[script.MetaPinVersion])
		assert.NotContains(t, md, script.MetaOperatorPrincipal, "a workflow run is not operator-origin")
	}
	assert.Empty(t, f.queue.PeekForDevice(otherTenantDevice), "a device of another tenant is never targeted")
}

func TestRunStep_RefusedAtStartForUndeclaredOrNonLiteralParameters(t *testing.T) {
	f := newRunStepFixture(t, true)
	vw := f.publishedRunWorkflow(t)
	for name, inputs := range map[string]map[string]interface{}{
		"undeclared":  {"targets": "all", "param_zone": "eu", "param_other": "x"},
		"non-literal": {"targets": "all", "param_zone": "{{ .x }}"},
		"no targets":  {"param_zone": "eu"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.start(vw, inputs)
			_, ok := workflow.AsInputsError(err)
			assert.True(t, ok, "an input error: %v", err)
			f.assertNothingStarted(t)
		})
	}
}

func TestRunStep_TargetsSelectInsideTheRunTenantOnly(t *testing.T) {
	f := newRunStepFixture(t, true)
	vw := f.publishedRunWorkflow(t)
	for name, targets := range map[string]string{
		"names a tenant":          "other-client/all",
		"another tenant's device": "id:" + otherTenantDevice,
		"not a selector":          "bogus:1",
	} {
		t.Run(name, func(t *testing.T) {
			exec, err := f.start(vw, map[string]interface{}{"targets": targets, "param_zone": "eu"})
			require.NoError(t, err)
			waitExecution(t, exec)
			assert.Equal(t, workflow.StatusFailed, exec.GetStatus())
			f.assertNothingStarted(t)
		})
	}
}

// retiredDevices are a deregistered and a revoked device of the run tenant.
func retiredDevices() []fleet.StewardData {
	return []fleet.StewardData{
		{ID: "dev-deregistered", TenantID: rsRunTenant, Status: "deregistered"},
		{ID: "dev-revoked", TenantID: rsRunTenant, Status: "revoked"},
	}
}

// TestRunStep_RetiredDeviceIsNeverATarget: the targets "all" leave out a deregistered and a
// revoked device of the run tenant, and targets that name one, alone or beside a reachable
// device, refuse the step with nothing queued.
func TestRunStep_RetiredDeviceIsNeverATarget(t *testing.T) {
	run := func(t *testing.T, targets string) (*runStepFixture, *workflow.WorkflowExecution) {
		f := newRunStepFixture(t, true, retiredDevices()...)
		exec, err := f.start(f.publishedRunWorkflow(t), map[string]interface{}{"targets": targets, "param_zone": "eu"})
		require.NoError(t, err)
		waitExecution(t, exec)
		return f, exec
	}

	t.Run("all", func(t *testing.T) {
		f, exec := run(t, "all")
		require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
		runID, _ := publishedStepOutput(t, exec, "s0")["run_id"].(string)
		jobs, err := f.runs.ListRunJobs(context.Background(), runID)
		require.NoError(t, err)
		var devices []string
		for _, j := range jobs {
			devices = append(devices, j.DeviceID)
		}
		assert.ElementsMatch(t, []string{paramDeviceA, paramDeviceB}, devices)
		assert.Equal(t, 2, f.queued(), "nothing is queued for a retired device")
	})
	const noneReached = "the targets matched no device in the run tenant that a script can be sent to"
	for targets, wantErr := range map[string]string{
		"id:dev-deregistered":                      noneReached,
		"id:dev-revoked":                           noneReached,
		"id:" + paramDeviceA + ",dev-deregistered": `a device (2 of 2) that is not a matched device of the run tenant, or is deregistered or revoked`,
	} {
		t.Run(targets, func(t *testing.T) {
			f, exec := run(t, targets)
			assert.Equal(t, workflow.StatusFailed, exec.GetStatus())
			assert.Contains(t, exec.GetError(), wantErr)
			f.assertNothingStarted(t)
		})
	}
}

// TestScriptStep_RetiredDeviceIsNeverATarget: the same rule for the devices and the
// device_filter a step carries. A restricted step refuses a named retired device; an
// unpublished step drops it, as any named device it cannot target.
func TestScriptStep_RetiredDeviceIsNeverATarget(t *testing.T) {
	devices := append(retiredDevices(), fleet.StewardData{ID: "dev-ok", TenantID: rsRunTenant, Status: "active"})
	fq := fleet.NewMemoryQuery(&testStewardProvider{stewards: devices})
	named := func() *ScriptStepConfig {
		return &ScriptStepConfig{ScriptID: "inventory", ScriptVersion: "1.0.0", Devices: []string{"dev-ok", "dev-deregistered"}}
	}

	t.Run("a named device refuses the whole restricted step", func(t *testing.T) {
		f := newRestrictedFixture(t)
		f.put(t, rsOwnerTenant, "inventory", "echo ok\n")
		_, err := f.node(named(), fq).Execute(context.Background(), workflow.NodeInput{})
		require.ErrorContains(t, err, `device "dev-deregistered" is not a device of the run tenant, or is deregistered or revoked`)
		assert.Zero(t, f.queued())
	})
	for name, cfg := range map[string]*ScriptStepConfig{
		"devices": named(), "device_filter": {DeviceFilter: &fleet.Filter{}},
	} {
		t.Run("an unpublished step targets the reachable device only: "+name, func(t *testing.T) {
			n := NewScriptNode("s", "s", cfg, nil, nil)
			n.SetFleetQuery(fq)
			n.SetTenantID(rsRunTenant)
			ids, err := n.resolveDeviceIDs(context.Background())
			require.NoError(t, err)
			assert.Equal(t, []string{"dev-ok"}, ids)
		})
	}
}

// TestRunStep_RepeatedTargetTermRefused: a targets input that repeats a single-value term
// fails the step with nothing queued, although devices match its last value; that value
// alone starts the run.
func TestRunStep_RepeatedTargetTermRefused(t *testing.T) {
	f := newRunStepFixture(t, true)
	vw := f.publishedRunWorkflow(t)
	run := func(targets string) *workflow.WorkflowExecution {
		exec, err := f.start(vw, map[string]interface{}{"targets": targets, "param_zone": "eu"})
		require.NoError(t, err)
		waitExecution(t, exec)
		return exec
	}

	exec := run("os:windows os:linux")
	assert.Equal(t, workflow.StatusFailed, exec.GetStatus())
	assert.Contains(t, exec.GetError(), "a term that takes one value and is given more than once")
	f.assertNothingStarted(t)

	exec = run("os:linux")
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	assert.NotZero(t, f.queued())
}

func TestRunStep_RefusedWithoutARunManager(t *testing.T) {
	f := newRunStepFixture(t, false)
	vw := f.publishedRunWorkflow(t)
	exec, err := f.start(vw, map[string]interface{}{"targets": "all", "param_zone": "eu"})
	require.NoError(t, err)
	waitExecution(t, exec)
	assert.Equal(t, workflow.StatusFailed, exec.GetStatus())
	assert.Zero(t, f.queued())
}

func TestRunStep_UnpublishedVersionNeverStarts(t *testing.T) {
	f := newRunStepFixture(t, true)
	f.published.Store(false)
	vs := f.put(t, rsRunTenant, "inventory", "echo ok\n")
	vw, err := workflow.BuildScriptRunWorkflow(rsRunTenant, vs)
	require.NoError(t, err)
	_, err = f.start(vw, map[string]interface{}{"targets": "all"})
	assert.ErrorIs(t, err, workflow.ErrScriptStepNotRestricted)
	f.assertNothingStarted(t)
}

// A run step never takes devices or parameters from its content: content that adds
// devices to the step is not what the script version builds, so the run never starts
// (a stored Publication over it does not help). A restricted (grant) execution
// accepts the run-input keys of the built-in workflow but refuses a step that mixes
// them with devices, a filter or parameter values.
func TestRunStep_ContentCarriesNoTargetsOrParameters(t *testing.T) {
	f := newRunStepFixture(t, true)
	vs := f.put(t, rsRunTenant, "inventory", "echo ok\n")
	vw, err := workflow.BuildScriptRunWorkflow(rsRunTenant, vs)
	require.NoError(t, err)
	vw.Steps[0].Config["devices"] = []interface{}{paramDeviceA}
	f.publisher.publish(t, rsRunTenant, vw)
	_, err = f.start(vw, map[string]interface{}{"targets": "all"})
	assert.ErrorIs(t, err, workflow.ErrScriptStepNotRestricted)
	f.assertNothingStarted(t)

	assert.NoError(t, validateRestrictedStepConfig(map[string]interface{}{"script_id": "x", "target_input": "targets",
		"parameter_inputs": map[string]interface{}{"zone": "param_zone"}, "script_approval_hash": "h"}))
	for name, cfg := range map[string]*ScriptStepConfig{
		"devices":    {ScriptID: "x", TargetInput: "targets", Devices: []string{paramDeviceA}},
		"parameters": {ScriptID: "x", TargetInput: "targets", Parameters: map[string]string{"zone": "eu"}},
		"no targets": {ScriptID: "x", ParameterInputs: map[string]string{"zone": "param_zone"}},
	} {
		n := &ScriptNode{config: cfg}
		step, devices, err := n.bindRestrictedRunInputs(context.Background(), vs)
		assert.Error(t, err, name)
		assert.Nil(t, step, name)
		assert.Nil(t, devices, name)
	}
}

// runStepNode is the run step of the published one-step workflow vw, as the step
// executor builds it, with the admitted run-input snapshot snapshot.
func (f *runStepFixture) runStepNode(t *testing.T, vw *workflow.VersionedWorkflow, snapshot map[string]interface{}) *ScriptNode {
	t.Helper()
	cfg, err := parseScriptStepConfig(vw.Steps[0].Config)
	require.NoError(t, err)
	stewards := []fleet.StewardData{{ID: otherTenantDevice, TenantID: "other-client", Status: "online", LastHeartbeat: time.Now()}}
	for id, attrs := range twoSiteDevices() {
		stewards = append(stewards, fleet.StewardData{ID: id, TenantID: rsRunTenant, Status: "online", LastHeartbeat: time.Now(), DNAAttributes: attrs})
	}
	n := NewScriptNode("run", "run", cfg, f.repo, f.monitor)
	n.SetExecutionQueue(f.queue)
	n.SetFleetQuery(fleet.NewMemoryQuery(&testStewardProvider{stewards: stewards}))
	n.SetTenantID(rsRunTenant)
	bindings, err := workflow.ResolveScriptBindings(rsRunTenant, vw, f.repo)
	require.NoError(t, err)
	n.SetPublishedFrom("", bindings)
	n.runs, n.runInputs = f.runs, snapshot
	n.origin = runStepOrigin{executionID: "exec-1", workflowName: vw.Name, startedBy: "alice"}
	return n
}

// A step that ran before the run step can set any variable (an http step named
// "param" sets param_body, a loop its item): the run step reads its targets and
// parameter values only from the snapshot admitted at start.
func TestRunStep_ReadsOnlyTheAdmittedSnapshotNotTheLiveVariables(t *testing.T) {
	f := newRunStepFixture(t, true)
	vw := f.publishedRunWorkflow(t)
	n := f.runStepNode(t, vw, map[string]interface{}{"targets": "id:" + paramDeviceA, "param_zone": "eu"})

	out, err := n.Execute(context.Background(), workflow.NodeInput{Data: map[string]interface{}{
		"targets": "all", "param_zone": "{{ injected }}", "param_site": "x", "param_body": "set by an earlier step",
	}})
	require.NoError(t, err)
	require.True(t, out.Success, out.Error)
	assert.Equal(t, map[string]string{"site": "site-a", "zone": "eu"}, queuedParams(f.restrictedFixture, paramDeviceA))
	assert.Empty(t, f.queue.PeekForDevice(paramDeviceB), "the live targets variable does not widen the run")
}

// A run step with no admitted snapshot (no targets input) runs nothing, whatever the
// live variables hold.
func TestRunStep_NoSnapshotRunsNothing(t *testing.T) {
	f := newRunStepFixture(t, true)
	vw := f.publishedRunWorkflow(t)
	n := f.runStepNode(t, vw, nil)
	out, err := n.Execute(context.Background(), workflow.NodeInput{Data: map[string]interface{}{"targets": "all", "param_zone": "eu"}})
	require.Error(t, err)
	assert.False(t, out.Success)
	f.assertNothingStarted(t)
}

// A selector naming a device the run tenant's matches do not hold is refused, not
// silently narrowed.
func TestRunStep_NamedDeviceOutsideTheRunTenantRefusesTheRun(t *testing.T) {
	f := newRunStepFixture(t, true)
	vw := f.publishedRunWorkflow(t)
	for name, targets := range map[string]string{
		"another tenant's device": "id:" + paramDeviceA + "," + otherTenantDevice,
		"unknown device":          "id:" + paramDeviceA + ",no-such-device",
	} {
		t.Run(name, func(t *testing.T) {
			n := f.runStepNode(t, vw, map[string]interface{}{"targets": targets, "param_zone": "eu"})
			_, err := n.Execute(context.Background(), workflow.NodeInput{})
			require.Error(t, err)
			f.assertNothingStarted(t)
		})
	}
}

// The engine takes the snapshot from the admitted values at start.
func TestRunStep_EngineSnapshotsTheAdmittedInputs(t *testing.T) {
	f := newRunStepFixture(t, true)
	vw := f.publishedRunWorkflow(t)
	exec, err := f.start(vw, map[string]interface{}{"targets": "all", "param_zone": "eu", "other": "kept out"})
	require.NoError(t, err)
	waitExecution(t, exec)
	assert.Equal(t, map[string]interface{}{"targets": "all", "param_zone": "eu"}, exec.RunInputs)
}

// startWithOrigin is start with the run record naming origin, as the engine's run
// entry points record it.
func (f *runStepFixture) startWithOrigin(vw *workflow.VersionedWorkflow, origin business.RunOrigin) (*workflow.WorkflowExecution, error) {
	return f.startAs(vw, workflow.RunInitiator{Kind: workflow.RunInitiatorUser, ID: "alice"}, origin)
}

// startAs starts vw like startWithOrigin, recorded as started by by.
func (f *runStepFixture) startAs(vw *workflow.VersionedWorkflow, by workflow.RunInitiator, origin business.RunOrigin) (*workflow.WorkflowExecution, error) {
	ctx := workflow.WithRunRecord(workflow.WithExecutingVersion(tenantCtx(), vw), workflow.RunRecord{
		StartedBy: by,
		Authority: workflow.RunAuthorityCaller, Version: vw.SemanticVersion.String(), Origin: &origin,
	})
	return f.engine.ExecuteWorkflow(ctx, vw.Workflow, map[string]interface{}{"targets": "all", "param_zone": "eu"})
}

// Only a run now by a person of a script-run workflow puts the person on the queue
// entries as the operator principal (the operator-origin marker a locked steward
// accepts). A schedule, an event, a grant, an API key and a run of any other
// workflow never carry it.
func TestRunStep_OperatorPrincipalOnlyForAPersonsRunNow(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name   string
		origin business.RunOrigin
		want   string
	}{
		{"person", business.RunOrigin{Kind: business.RunOriginPerson, ID: "acct-alice", StartedAt: now}, "acct-alice"},
		{"api key", business.RunOrigin{Kind: business.RunOriginAPIKey, ID: "key-1", StartedAt: now}, ""},
		{"trigger", business.RunOrigin{Kind: business.RunOriginTrigger, ID: "trg-1", Tenant: rsRunTenant, Owner: "acct-alice", StartedAt: now}, ""},
		{"trigger run now by a person", business.RunOrigin{Kind: business.RunOriginTrigger, ID: "trg-1", Tenant: rsRunTenant, Owner: "acct-alice", StartedAt: now,
			By: &business.RunOrigin{Kind: business.RunOriginPerson, ID: "acct-alice"}}, ""},
		{"grant", business.RunOrigin{Kind: business.RunOriginGrant, ID: "grant-1", Tenant: rsRunTenant, StartedAt: now}, ""},
		{"person without id", business.RunOrigin{Kind: business.RunOriginPerson, StartedAt: now}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newRunStepFixture(t, true)
			vw := f.publishedRunWorkflow(t)
			exec, err := f.startWithOrigin(vw, tc.origin)
			require.NoError(t, err)
			waitExecution(t, exec)
			require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
			for _, device := range []string{paramDeviceA, paramDeviceB} {
				peek := f.queue.PeekForDevice(device)
				require.Len(t, peek, 1)
				got, has := peek[0].Metadata[script.MetaOperatorPrincipal]
				if tc.want == "" {
					assert.False(t, has, "no operator principal")
					continue
				}
				assert.Equal(t, tc.want, got)
			}
		})
	}
}

// A run of the script-run workflow that a script starts through the steward relay
// carries the starting run's origin, which may be a person's (Epic #6900), but it is
// not that person's run now: its queue entries never carry the operator principal,
// so it never reaches a locked-down steward.
func TestRunStep_RelayStartedRunHasNoOperatorPrincipal(t *testing.T) {
	f := newRunStepFixture(t, true)
	vw := f.publishedRunWorkflow(t)
	person := business.RunOrigin{Kind: business.RunOriginPerson, ID: "acct-alice", StartedAt: time.Now().UTC()}
	exec, err := f.startAs(vw, workflow.RunInitiator{Kind: workflow.RunInitiatorRelay, ID: "relay:dev-a:exec-1"}, person)
	require.NoError(t, err)
	waitExecution(t, exec)
	require.Equal(t, workflow.StatusCompleted, exec.GetStatus(), exec.GetError())
	for _, device := range []string{paramDeviceA, paramDeviceB} {
		peek := f.queue.PeekForDevice(device)
		require.Len(t, peek, 1)
		_, has := peek[0].Metadata[script.MetaOperatorPrincipal]
		assert.False(t, has, "a relay-started run is not a person's run now")
	}
}

// The principal is decided from the run's origin, the workflow's name and its stored
// content: a workflow that is not exactly the script's script-run workflow never
// yields one.
func TestRunStepOperatorPrincipal_OnlyForTheScriptsOwnRunWorkflow(t *testing.T) {
	f := newRunStepFixture(t, true)
	vw := f.publishedRunWorkflow(t)
	lib, err := f.repo.ForTenant(rsRunTenant)
	require.NoError(t, err)
	vs, err := lib.Get("inventory", "1.0.0")
	require.NoError(t, err)
	hash, err := workflow.CanonicalWorkflowHash(vw)
	require.NoError(t, err)
	person := business.RunOrigin{Kind: business.RunOriginPerson, ID: "acct-alice"}
	node := func(name, recordVersion, publishedHash string) *ScriptNode {
		return &ScriptNode{
			config:    &ScriptStepConfig{ScriptID: "inventory"},
			runOrigin: person, libraryTenant: rsRunTenant,
			origin: runStepOrigin{workflowName: name, recordVersion: recordVersion,
				publishedHash: publishedHash, publishedVersion: "1.0.0", startedByKind: workflow.RunInitiatorUser},
		}
	}
	assert.Equal(t, "acct-alice", node("script-run-inventory", "1.0.0", hash).runStepOperatorPrincipal(vs))
	assert.Empty(t, node("nightly-inventory", "1.0.0", hash).runStepOperatorPrincipal(vs))
	assert.Empty(t, node("script-run-other", "1.0.0", hash).runStepOperatorPrincipal(vs))
	assert.Empty(t, node("script-run-inventory", "1.0.0", "other-content-hash").runStepOperatorPrincipal(vs),
		"a stored version whose content is not what the script builds")
	assert.Empty(t, node("script-run-inventory", "", hash).runStepOperatorPrincipal(vs),
		"a nested run (a parent workflow's call) names no version")
	assert.Empty(t, node("", "", "").runStepOperatorPrincipal(vs))
	other := node("script-run-inventory", "1.0.0", hash)
	other.libraryTenant = "other-client"
	assert.Empty(t, other.runStepOperatorPrincipal(vs), "the same script read from another tenant's library builds other content")
}

// A person's run now of a published script version with no permission list set is
// marked (the check rests on the admitted version's own content). A script-run
// definition that is not what the script builds never starts, even with a stored
// Publication over it, so nothing of it is queued or marked.
func TestRunStep_PrincipalNeedsTheBuiltContentNotAList(t *testing.T) {
	for _, tc := range []struct {
		name     string
		tamper   func(*workflow.VersionedWorkflow)
		wantMark bool
	}{
		{"built definition, no list set", func(*workflow.VersionedWorkflow) {}, true},
		{"tampered step name", func(vw *workflow.VersionedWorkflow) { vw.Steps[0].Name = "run-extra" }, false},
		{"tampered step config", func(vw *workflow.VersionedWorkflow) {
			vw.Steps[0].Config["script_version"] = "1.0.0"
			vw.Steps = append(vw.Steps, workflow.Step{Name: "tail", Type: workflow.StepTypeDelay, Config: map[string]interface{}{"duration": "1ms"}})
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRunStepFixture(t, true)
			vs := f.put(t, rsRunTenant, "inventory", "echo ok\n", siteParam(true),
				script.ScriptParameter{Name: "zone", Type: "string", Required: true})
			vw, err := workflow.BuildScriptRunWorkflow(rsRunTenant, vs)
			require.NoError(t, err)
			tc.tamper(vw)
			f.publisher.publish(t, rsRunTenant, vw)
			origin := business.RunOrigin{Kind: business.RunOriginPerson, ID: "acct-alice", StartedAt: time.Now().UTC()}
			exec, err := f.startWithOrigin(vw, origin)
			if !tc.wantMark {
				require.ErrorIs(t, err, workflow.ErrScriptStepNotRestricted, "content the script does not build never starts")
				f.assertNothingStarted(t)
				return
			}
			require.NoError(t, err)
			waitExecution(t, exec)
			queued := 0
			for _, device := range []string{paramDeviceA, paramDeviceB} {
				for _, e := range f.queue.PeekForDevice(device) {
					queued++
					got, has := e.Metadata[script.MetaOperatorPrincipal]
					assert.Equal(t, tc.wantMark, has, device)
					if tc.wantMark {
						assert.Equal(t, "acct-alice", got)
					}
				}
			}
			assert.Equal(t, 2, queued, "the run was admitted and queued either way")
		})
	}
}
