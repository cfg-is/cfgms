// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// workflowStep is a complete script step of a workflow execution on rollbackDevices.
func workflowStep() ScriptStep {
	return ScriptStep{
		Step:      scriptmodule.NewStepCapability(),
		Devices:   rollbackDevices(),
		TenantID:  "t",
		CreatedBy: "alice",
		ScriptRef: "s1",
		Shell:     scriptmodule.ShellBash,
		Params:    map[string]string{"p": "v"},
		Pin:       ScriptRunPin{OwnerTenant: "t", Version: "1.0.0", ApprovalHash: "h", ContentHash: "c", RequestedVersion: "1.0.0"},
		Workflow: &WorkflowOrigin{
			ExecutionID: "exec-1",
			Name:        "script-run-s1",
			ListVersion: &scriptmodule.ContentScopeWorkflow{OwnerTenant: "t", ID: "script-run-s1", Version: "1.0.0", ContentHash: "wf-hash"},
		},
	}
}

// A workflow script step creates one run record and one job per device: each queue
// entry carries the run and job ids, the script version pin and the workflow
// version whose list bounds the relay scope. It is not an operator run.
func TestStartScriptStep_WorkflowStepCreatesRunAndJobsPinnedToTheStep(t *testing.T) {
	ctx := context.Background()
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()

	runID, err := StartScriptStep(ctx, manager, queue, workflowStep())
	require.NoError(t, err)

	rec, err := manager.GetRun(ctx, runID)
	require.NoError(t, err)
	assert.Equal(t, RunStatusRunning, rec.Status)
	assert.Equal(t, "exec-1", rec.WorkflowExecutionID)
	assert.Equal(t, "script-run-s1", rec.WorkflowName)
	assert.Equal(t, "alice", rec.CreatedBy)
	assert.Equal(t, "1.0.0", rec.ScriptVersion)
	assert.Equal(t, "c", rec.ScriptHash)
	assert.Equal(t, 2, rec.JobCount)

	jobs, err := manager.ListRunJobs(ctx, runID)
	require.NoError(t, err)
	require.Len(t, jobs, 2)
	byDevice := map[string]*JobRecord{}
	for _, j := range jobs {
		byDevice[j.DeviceID] = j
	}
	for _, dev := range []string{"device-001", "device-002"} {
		queued := queue.PeekForDevice(dev)
		require.Len(t, queued, 1)
		md := queued[0].Metadata
		assert.Equal(t, runID, md["workflow_run_id"])
		assert.Equal(t, byDevice[dev].JobID, md["job_id"])
		assert.Equal(t, byDevice[dev].ExecutionID, queued[0].ExecutionID)
		assert.Equal(t, "exec-1", md["workflow_execution_id"])
		assert.Equal(t, "t", md["tenant_id"])
		assert.Equal(t, "step", md[scriptmodule.MetaPinAPIScope], "the step's relay scope is decided from its content at dispatch")
		assert.Equal(t, "script-run-s1", md[scriptmodule.MetaPinWorkflowID])
		assert.Equal(t, "1.0.0", md[scriptmodule.MetaPinWorkflowVersion])
		assert.Equal(t, "wf-hash", md[scriptmodule.MetaPinWorkflowContentHash])
		assert.NotContains(t, md, scriptmodule.MetaOperatorPrincipal, "a workflow run is not operator-origin")
		assert.NotContains(t, md, "required_api_scope")
		assert.Equal(t, "v", queued[0].Parameters["p"])
	}
}

// A step without the step capability or a workflow execution is refused with
// ErrLibraryScriptNeedsStep (one way in, Epic #6900); an incomplete pin is refused
// too. Nothing is created or queued.
func TestStartScriptStep_RefusesAMalformedStepWithNothingCreated(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate    func(*ScriptStep)
		needsStep bool
	}{
		"no step capability": {func(s *ScriptStep) { s.Step = scriptmodule.StepCapability{} }, true},
		"no workflow":        {func(s *ScriptStep) { s.Workflow = nil }, true},
		"no execution id":    {func(s *ScriptStep) { s.Workflow.ExecutionID = "" }, true},
		"incomplete pin":     {func(s *ScriptStep) { s.Pin.ApprovalHash = "" }, false},
	} {
		t.Run(name, func(t *testing.T) {
			manager := newTestSynthesisManager(t)
			queue := newTestExecutionQueue()
			step := workflowStep()
			wf := *step.Workflow
			step.Workflow = &wf
			tc.mutate(&step)
			_, err := StartScriptStep(context.Background(), manager, queue, step)
			require.Error(t, err)
			assert.Equal(t, tc.needsStep, errors.Is(err, scriptmodule.ErrLibraryScriptNeedsStep), "%v", err)
			runs, lerr := manager.store.ListRuns("t", 10, 0)
			require.NoError(t, lerr)
			assert.Empty(t, runs)
			assert.Empty(t, queue.PeekForDevice("device-001"))
		})
	}
}

// The workflow fields survive the store round trip on both run stores.
func TestRunStore_WorkflowOriginRoundTrips(t *testing.T) {
	store := newTestRunStore(t)
	rec := &RunRecord{RunID: "r1", TenantID: "t", Status: RunStatusPending, Filter: fleet.Filter{},
		WorkflowExecutionID: "exec-9", WorkflowName: "script-run-s9"}
	require.NoError(t, store.CreateRun(rec))
	got, err := store.GetRun("r1")
	require.NoError(t, err)
	assert.Equal(t, "exec-9", got.WorkflowExecutionID)
	assert.Equal(t, "script-run-s9", got.WorkflowName)

	b, err := toBusinessRun(rec)
	require.NoError(t, err)
	back := fromBusinessRun(b)
	assert.Equal(t, "exec-9", back.WorkflowExecutionID)
	assert.Equal(t, "script-run-s9", back.WorkflowName)
}

// Each device's parameters resolve from its own DNA, with the step's literal values
// taking priority, and an idempotent script's entries say so.
func TestStartScriptStep_ResolvesParamsPerDeviceAndMarksIdempotent(t *testing.T) {
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()
	step := workflowStep()
	step.Devices = []fleet.StewardResult{
		{ID: "device-linux", TenantID: "t", DNAAttributes: map[string]string{"device.os": "linux"}},
		{ID: "device-windows", TenantID: "t", DNAAttributes: map[string]string{"device.os": "windows"}},
	}
	step.Params = map[string]string{"env": "prod"}
	step.ScriptMeta = &scriptmodule.ScriptMetadata{
		ID: "s1", Name: "s1", Version: &scriptmodule.Version{Major: 1}, Shell: scriptmodule.ShellBash,
		Platform: []string{"linux", "windows"}, Idempotent: true,
		Parameters: []scriptmodule.ScriptParameter{
			{Name: "os", Type: "string", DNAPath: "device.os"},
			{Name: "env", Type: "string", Required: true},
		},
	}

	_, err := StartScriptStep(context.Background(), manager, queue, step)
	require.NoError(t, err)

	for dev, os := range map[string]string{"device-linux": "linux", "device-windows": "windows"} {
		queued := queue.PeekForDevice(dev)
		require.Len(t, queued, 1)
		assert.Equal(t, os, queued[0].Parameters["os"])
		assert.Equal(t, "prod", queued[0].Parameters["env"])
		assert.Equal(t, true, queued[0].Metadata["idempotent"])
	}
}

// A device whose parameters cannot be resolved refuses the step before anything is
// created or queued.
func TestStartScriptStep_ResolveFailureCreatesNothing(t *testing.T) {
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()
	step := workflowStep()
	step.Params = nil
	step.ScriptMeta = &scriptmodule.ScriptMetadata{Parameters: []scriptmodule.ScriptParameter{
		{Name: "os", Required: true, DNAPath: "os.name"},
	}}

	_, err := StartScriptStep(context.Background(), manager, queue, step)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "device-002")

	runs, lerr := manager.store.ListRuns("t", 10, 0)
	require.NoError(t, lerr)
	assert.Empty(t, runs, "no run may be created")
	assert.Empty(t, queue.PeekForDevice("device-001"), "nothing may be queued for the first device")
	assert.Empty(t, queue.PeekForDevice("device-002"))
}

func TestStartScriptStep_EnqueueFailureRollsBack(t *testing.T) {
	manager := newTestSynthesisManager(t)
	queue := newFailingQueue(2)

	_, err := StartScriptStep(context.Background(), manager, queue, workflowStep())
	assertRolledBack(t, manager, queue, err)
}

// Two runs of the same script and parameters for one device, pinned to different
// versions, are separate executions: both stay queued and each job record names
// the version its own queue entry delivers. The identical pin is de-duplicated.
func TestStartScriptStep_DifferentPinnedVersionsAreNotDeduplicated(t *testing.T) {
	ctx := context.Background()
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()
	stepFor := func(pin ScriptRunPin) ScriptStep {
		step := workflowStep()
		step.Devices = []fleet.StewardResult{{ID: "device-001", TenantID: "t"}}
		step.Pin = pin
		return step
	}
	pinV1 := ScriptRunPin{OwnerTenant: "t", Version: "1.0.0", ApprovalHash: "approval-v1", ContentHash: "content-v1"}
	pinV2 := ScriptRunPin{OwnerTenant: "t", Version: "1.1.0", ApprovalHash: "approval-v2", ContentHash: "content-v2"}

	runs := map[string]ScriptRunPin{}
	for _, pin := range []ScriptRunPin{pinV1, pinV2} {
		runID, err := StartScriptStep(ctx, manager, queue, stepFor(pin))
		require.NoError(t, err)
		runs[runID] = pin
	}
	require.Equal(t, 2, queue.GetQueueDepth("device-001"))

	byExecution := map[string]string{}
	for _, e := range queue.PeekForDevice("device-001") {
		byExecution[e.ExecutionID], _ = e.Metadata[scriptmodule.MetaPinVersion].(string)
	}
	for runID, pin := range runs {
		jobs, err := manager.ListRunJobs(ctx, runID)
		require.NoError(t, err)
		require.Len(t, jobs, 1)
		assert.Equal(t, pin.Version, jobs[0].ScriptVersion)
		assert.Equal(t, pin.ContentHash, jobs[0].ScriptHash)
		assert.Equal(t, pin.Version, byExecution[jobs[0].ExecutionID], "the entry of this job delivers the version the job names")
	}

	_, err := StartScriptStep(ctx, manager, queue, stepFor(pinV1))
	require.NoError(t, err)
	assert.Equal(t, 2, queue.GetQueueDepth("device-001"))
}

// deduplicatedDetail is the result_detail of a job whose device already had the
// same execution queued.
const deduplicatedDetail = "not run: the same script run was already queued for this device"

// oneDeviceStep is workflowStep on the given devices only.
func oneDeviceStep(deviceIDs ...string) ScriptStep {
	step := workflowStep()
	step.Devices = nil
	for _, id := range deviceIDs {
		step.Devices = append(step.Devices, fleet.StewardResult{ID: id, TenantID: "t"})
	}
	return step
}

// onlyJob returns the single job of runID.
func onlyJob(t *testing.T, manager *Manager, runID string) *JobRecord {
	t.Helper()
	jobs, err := manager.ListRunJobs(context.Background(), runID)
	require.NoError(t, err)
	require.Len(t, jobs, 1)
	return jobs[0]
}

// assertDeduplicated checks a job ended cancelled with result code deduplicated.
func assertDeduplicated(t *testing.T, job *JobRecord) {
	t.Helper()
	assert.Equal(t, JobStatusCancelled, job.Status)
	assert.Equal(t, ResultCodeDeduplicated, job.ResultCode)
	assert.NotNil(t, job.CompletedAt, "a de-duplicated job records when it ended")
	assert.Equal(t, deduplicatedDetail, JobResultDetail(job))
}

// A second run of the same step for a device whose queue still holds the first
// run's execution queues nothing: its job ends cancelled with result code
// deduplicated and the run, whose every job is cancelled, ends cancelled. The
// queue keeps the first run's entry, and the first run's result does not reach
// the second run.
func TestStartScriptStep_DeduplicatedJobEndsCancelled(t *testing.T) {
	ctx := context.Background()
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()

	run1, err := StartScriptStep(ctx, manager, queue, oneDeviceStep("device-001"))
	require.NoError(t, err)
	run2, err := StartScriptStep(ctx, manager, queue, oneDeviceStep("device-001"))
	require.NoError(t, err)

	job1 := onlyJob(t, manager, run1)
	require.Equal(t, 1, queue.GetQueueDepth("device-001"))
	queued := queue.PeekForDevice("device-001")
	require.Len(t, queued, 1)
	assert.Equal(t, job1.ExecutionID, queued[0].ExecutionID, "the queue keeps the first run's entry")

	job2 := onlyJob(t, manager, run2)
	assertDeduplicated(t, job2)

	rec2, err := manager.GetRun(ctx, run2)
	require.NoError(t, err)
	assert.Equal(t, RunStatusCancelled, rec2.Status, "a run whose every job is cancelled ends cancelled")
	assert.Equal(t, 0, rec2.CompletedJobs)
	assert.Equal(t, 0, rec2.FailedJobs)

	require.NoError(t, manager.RecordJobResult(ctx, run1, job1.JobID, job1.ExecutionID, false, "out", "", 0))

	rec1, err := manager.GetRun(ctx, run1)
	require.NoError(t, err)
	assert.Equal(t, RunStatusCompleted, rec1.Status)

	rec2, err = manager.GetRun(ctx, run2)
	require.NoError(t, err)
	assert.Equal(t, RunStatusCancelled, rec2.Status, "the first run's result does not reach the second run")
	assert.Equal(t, 0, rec2.CompletedJobs)
	after := onlyJob(t, manager, run2)
	assertDeduplicated(t, after)
	assert.Empty(t, after.Output, "the second job does not follow the first run's entry")
	assert.Equal(t, job2.CompletedAt, after.CompletedAt)
}

// A run de-duplicated on one of its devices keeps running for the others and
// finishes on their results; the cancelled job counts toward neither total.
func TestStartScriptStep_PartlyDeduplicatedRunFinishes(t *testing.T) {
	ctx := context.Background()
	manager := newTestSynthesisManager(t)
	queue := newTestExecutionQueue()

	_, err := StartScriptStep(ctx, manager, queue, oneDeviceStep("device-a"))
	require.NoError(t, err)
	run2, err := StartScriptStep(ctx, manager, queue, oneDeviceStep("device-a", "device-b"))
	require.NoError(t, err)

	rec2, err := manager.GetRun(ctx, run2)
	require.NoError(t, err)
	assert.Equal(t, RunStatusRunning, rec2.Status)

	jobs, err := manager.ListRunJobs(ctx, run2)
	require.NoError(t, err)
	require.Len(t, jobs, 2)
	byDevice := map[string]*JobRecord{}
	for _, j := range jobs {
		byDevice[j.DeviceID] = j
	}
	assertDeduplicated(t, byDevice["device-a"])
	jobB := byDevice["device-b"]
	assert.Equal(t, JobStatusPending, jobB.Status)
	assert.Empty(t, jobB.ResultCode)
	assert.Equal(t, 1, queue.GetQueueDepth("device-a"), "device-a keeps only the first run's entry")
	queuedB := queue.PeekForDevice("device-b")
	require.Len(t, queuedB, 1)
	assert.Equal(t, jobB.ExecutionID, queuedB[0].ExecutionID)

	require.NoError(t, manager.RecordJobResult(ctx, run2, jobB.JobID, jobB.ExecutionID, false, "out", "", 0))

	rec2, err = manager.GetRun(ctx, run2)
	require.NoError(t, err)
	assert.Equal(t, RunStatusCompleted, rec2.Status)
	assert.Equal(t, 1, rec2.CompletedJobs)
	assert.Equal(t, 0, rec2.FailedJobs)
}

// failingResultCodeStore is the real run store with UpdateJobResultCode failing,
// so recording a de-duplicated job's outcome fails.
type failingResultCodeStore struct{ RunStore }

func (failingResultCodeStore) UpdateJobResultCode(string, string) (bool, error) {
	return false, errors.New("injected result code failure")
}

// When the outcome of a de-duplicated job cannot be recorded, the run is rolled
// back (failed, its jobs cancelled) and the first run's queue entry, which this
// run did not queue, stays queued.
func TestStartScriptStep_DeduplicateStoreFailureRollsBackAndKeepsTheOtherRunsEntry(t *testing.T) {
	ctx := context.Background()
	store := newTestRunStore(t)
	manager := NewManager(store, nil)
	failing := NewManager(failingResultCodeStore{RunStore: store}, nil)
	queue := newTestExecutionQueue()

	run1, err := StartScriptStep(ctx, manager, queue, oneDeviceStep("device-001"))
	require.NoError(t, err)
	job1 := onlyJob(t, manager, run1)

	_, err = StartScriptStep(ctx, failing, queue, oneDeviceStep("device-001"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "injected result code failure")

	runs, err := store.ListRuns("t", 10, 0)
	require.NoError(t, err)
	require.Len(t, runs, 2)
	var run2 string
	for _, r := range runs {
		if r.RunID != run1 {
			run2 = r.RunID
		}
	}
	rec2, err := manager.GetRun(ctx, run2)
	require.NoError(t, err)
	assert.Equal(t, RunStatusFailed, rec2.Status)
	jobs2, err := manager.ListRunJobs(ctx, run2)
	require.NoError(t, err)
	require.Len(t, jobs2, 1)
	assert.Equal(t, JobStatusCancelled, jobs2[0].Status)

	require.Equal(t, 1, queue.GetQueueDepth("device-001"))
	queued := queue.PeekForDevice("device-001")
	require.Len(t, queued, 1)
	assert.Equal(t, job1.ExecutionID, queued[0].ExecutionID, "the rollback does not cancel the first run's entry")

	rec1, err := manager.GetRun(ctx, run1)
	require.NoError(t, err)
	assert.Equal(t, RunStatusRunning, rec1.Status)
}

// A person's signed run now records the kind of its signature, passkey for a
// WebAuthn proof and certificate for an X.509 proof, and reads back the person as
// its signer. A run without a person's signature, or with one but no person as
// its operator principal, records none.
func TestStartScriptStep_RecordsTheSignatureKindOfAPersonsSignedRun(t *testing.T) {
	x509 := &scriptmodule.PersonRunSignature{RunSignature: business.RunSignature{
		ScriptID: "s1", Algorithm: "ecdsa-sha256", Value: "sig", PublicKey: "pem"}}
	webAuthn := &scriptmodule.PersonRunSignature{RunSignature: business.RunSignature{
		ScriptID: "s1", WebAuthnAuthenticatorData: "ad", WebAuthnClientDataJSON: "cd",
		WebAuthnSignature: "sg", WebAuthnCredentialID: "id"}}
	for name, tc := range map[string]struct {
		principal string
		sig       *scriptmodule.PersonRunSignature
		wantKind  string
		wantBy    string
	}{
		"certificate":           {"alice", x509, business.RunSignatureKindCertificate, "alice"},
		"passkey":               {"alice", webAuthn, business.RunSignatureKindPasskey, "alice"},
		"unsigned":              {"", nil, "", ""},
		"no operator principal": {"", x509, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			manager := newTestSynthesisManager(t)
			step := workflowStep()
			step.OperatorPrincipal = tc.principal
			step.PersonRun = tc.sig
			runID, err := StartScriptStep(ctx, manager, newTestExecutionQueue(), step)
			require.NoError(t, err)

			rec, err := manager.GetRun(ctx, runID)
			require.NoError(t, err)
			assert.Equal(t, tc.wantKind, rec.SignatureKind)
			assert.Equal(t, tc.wantBy, rec.SignedBy())

			b, err := toBusinessRun(rec)
			require.NoError(t, err)
			assert.Equal(t, tc.wantKind, b.SignatureKind, "the shared store is given the kind")
			assert.Equal(t, tc.wantKind, fromBusinessRun(b).SignatureKind, "the shared store's run reads back the kind")
		})
	}
}

// Issue #7477: a parameter whose DNA source cannot be read for one device, its stored DNA or
// its tags, refuses the step before any run, job or queue entry is created.
func TestStartScriptStep_ParameterFromUnreadDNAOrTagsQueuesNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		dnaPath string
		mark    func(*fleet.StewardResult)
	}{
		"DNA":  {"network.site_code", func(d *fleet.StewardResult) { d.DNAUnread = true }},
		"tags": {"tags", func(d *fleet.StewardResult) { d.TagsUnread = true }},
	} {
		t.Run(name, func(t *testing.T) {
			manager := newTestSynthesisManager(t)
			queue := newTestExecutionQueue()
			step := workflowStep()
			tc.mark(&step.Devices[len(step.Devices)-1])
			step.ScriptMeta = &scriptmodule.ScriptMetadata{Parameters: []scriptmodule.ScriptParameter{
				{Name: "site", Type: "string", DNAPath: tc.dnaPath, Default: "default-site"},
			}}

			_, err := StartScriptStep(context.Background(), manager, queue, step)

			require.Error(t, err)
			assert.Contains(t, err.Error(), name+" of the device, which cannot be read")
			runs, err := manager.store.ListRuns(step.TenantID, 10, 0)
			require.NoError(t, err)
			assert.Empty(t, runs)
			for _, device := range step.Devices {
				assert.Zero(t, queue.GetQueueDepth(device.ID), device.ID)
			}
		})
	}
}
