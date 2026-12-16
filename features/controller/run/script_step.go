// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/cfgis/cfgms/features/controller/fleet"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// ScriptStep is one run of a pinned library script version on resolved devices:
// a direct operator run (POST /api/v1/runs/script), a run under an automation grant
// and the script step of a workflow execution all start through StartScriptStep.
type ScriptStep struct {
	// Devices are the already-authorized devices: exactly these are dispatched.
	Devices []fleet.StewardResult
	// TenantID is the run tenant; CreatedBy is who started the run.
	TenantID, CreatedBy string
	// Filter is recorded on the run for display only; its TenantID is the run tenant.
	Filter    fleet.Filter
	ScriptRef string
	Shell     scriptmodule.ShellType
	// Params are the literal parameter values; ScriptMeta (optional) and
	// ParamBindings (optional) drive per-device resolution via ResolveParams, so a
	// DNA-bound parameter is filled per device.
	Params        map[string]string
	ScriptMeta    *scriptmodule.ScriptMetadata
	ParamBindings map[string]string
	// RequiredAPIScope is the scope an operator run is queued with (WithPin); a
	// grant run and a workflow step decide theirs from their content at dispatch
	// and carry none.
	RequiredAPIScope []string
	// Pin binds every queued command to the library version (see ScriptRunPin).
	Pin ScriptRunPin
	// Workflow is set for the script step of a workflow execution.
	Workflow *WorkflowOrigin
}

// WorkflowOrigin names the workflow execution whose script step starts a run.
type WorkflowOrigin struct {
	// ExecutionID and Name identify the execution; both are recorded on the run.
	ExecutionID, Name string
	// ListVersion is the stored workflow version whose permission list bounds the
	// relay scope (nil: the version names no list).
	ListVersion *scriptmodule.ContentScopeWorkflow
}

// validate refuses a step whose kind is not exactly one of: an operator run (pin
// without guard), a grant run (pin with both guard fields) or a workflow step (pin
// without guard, an execution id and no queued scope). Every pin must be complete.
func (s *ScriptStep) validate() error {
	if !s.Pin.complete() {
		return errors.New("start script step: the pin needs owner tenant, version, approval hash and content hash")
	}
	halfGuard := (s.Pin.GuardRunID == "") != (s.Pin.GuardGrantID == "")
	switch {
	case halfGuard:
		return errors.New("start script step: a guard needs both a run id and a grant id")
	case s.Workflow == nil:
		return nil
	case s.Pin.guarded():
		return errors.New("start script step: a workflow step is not a grant run")
	case s.Workflow.ExecutionID == "":
		return errors.New("start script step: a workflow step needs its execution id")
	case len(s.RequiredAPIScope) > 0:
		return errors.New("start script step: a workflow step's scope is decided from its content at dispatch")
	}
	return nil
}

// StartScriptStep creates a RunRecord plus one JobRecord per device, each backed by
// a QueuedExecution whose metadata carries workflow_run_id (the run id) and job_id,
// so GET /api/v1/runs/{id}, its jobs and its cancel work the same for every kind of
// run. Every device's parameters resolve before anything is created; a failure
// later rolls back what was created. It returns the new run id.
func StartScriptStep(ctx context.Context, manager *Manager, executionQueue *scriptmodule.ExecutionQueue, step ScriptStep) (string, error) {
	if err := step.validate(); err != nil {
		return "", err
	}
	step.Filter.TenantID = step.TenantID

	// Resolve every device's parameters before creating anything, so a resolution
	// failure leaves no run, job or queued execution behind.
	resolvedByDevice, err := resolveDeviceParams(step.Devices, step.ScriptMeta, step.ParamBindings, step.Params)
	if err != nil {
		return "", err
	}

	runID := uuid.New().String()
	now := time.Now().UTC()
	if err := manager.store.CreateRun(step.runRecord(runID, now)); err != nil {
		return "", fmt.Errorf("synthesize script run: create run: %w", err)
	}

	progress := &synthesisProgress{}
	for _, device := range step.Devices {
		if err := step.queueDevice(manager, executionQueue, progress, runID, now, device, resolvedByDevice[device.ID]); err != nil {
			return "", rollbackSynthesis(manager, executionQueue, runID, progress, err)
		}
	}

	if err := manager.store.UpdateRunStatus(runID, RunStatusRunning); err != nil {
		return "", rollbackSynthesis(manager, executionQueue, runID, progress, fmt.Errorf("synthesize script run: update run status: %w", err))
	}
	return runID, nil
}

// runRecord is the pending run record of the step.
func (s *ScriptStep) runRecord(runID string, now time.Time) *RunRecord {
	run := &RunRecord{
		RunID:                  runID,
		TenantID:               s.TenantID,
		CreatedBy:              s.CreatedBy,
		CreatedAt:              now,
		Status:                 RunStatusPending,
		Filter:                 s.Filter,
		ScriptRef:              s.ScriptRef,
		ScriptVersion:          s.Pin.Version,
		ScriptHash:             s.Pin.ContentHash,
		ScriptVersionRequested: s.Pin.RequestedVersion,
		Shell:                  s.Shell,
		JobCount:               len(s.Devices),
	}
	if s.Workflow != nil {
		run.WorkflowExecutionID = s.Workflow.ExecutionID
		run.WorkflowName = s.Workflow.Name
	}
	return run
}

// queueDevice creates the job of one device and queues its execution.
func (s *ScriptStep) queueDevice(manager *Manager, executionQueue *scriptmodule.ExecutionQueue, progress *synthesisProgress,
	runID string, now time.Time, device fleet.StewardResult, params map[string]string) error {
	jobID := uuid.New().String()
	executionID := uuid.New().String()
	job := &JobRecord{
		JobID:         jobID,
		RunID:         runID,
		DeviceID:      device.ID,
		ExecutionID:   executionID,
		Status:        JobStatusPending,
		CreatedAt:     now,
		ScriptVersion: s.Pin.Version,
		ScriptHash:    s.Pin.ContentHash,
	}
	progress.jobIDs = append(progress.jobIDs, jobID)
	if err := manager.store.CreateJob(job); err != nil {
		return fmt.Errorf("synthesize script run: create job for device %s: %w", device.ID, err)
	}
	spec := scriptExecutionSpec{
		executionID: executionID, runID: runID, jobID: jobID, tenantID: s.TenantID, createdBy: s.CreatedBy,
		scriptRef: s.ScriptRef, shell: s.Shell, params: params,
		requiredAPIScope: s.RequiredAPIScope, pin: s.Pin, workflow: s.Workflow,
	}
	if s.ScriptMeta != nil {
		spec.idempotent = s.ScriptMeta.Idempotent
		spec.timeout = s.ScriptMeta.Timeout
	}
	if err := progress.enqueue(executionQueue, device.ID, newScriptExecution(spec)); err != nil {
		return fmt.Errorf("synthesize script run: enqueue for device %s: %w", device.ID, err)
	}
	return nil
}

// resolveDeviceParams resolves the parameters of every device, failing on the first
// device whose parameters cannot be resolved.
func resolveDeviceParams(devices []fleet.StewardResult, scriptMeta *scriptmodule.ScriptMetadata, paramPlatformBindings, runtimeParams map[string]string) (map[string]map[string]string, error) {
	resolvedByDevice := make(map[string]map[string]string, len(devices))
	for _, device := range devices {
		resolved, err := scriptmodule.ResolveParams(scriptMeta, paramPlatformBindings, runtimeParams, device.DNAAttributes)
		if err != nil {
			return nil, fmt.Errorf("synthesize script run: resolve params for device %s: %w", device.ID, err)
		}
		resolvedByDevice[device.ID] = resolved
	}
	return resolvedByDevice, nil
}

// scriptExecutionSpec is what one queued script execution of a synthesized run is
// built from.
type scriptExecutionSpec struct {
	executionID, runID, jobID, tenantID, createdBy string
	scriptRef                                      string
	shell                                          scriptmodule.ShellType
	params                                         map[string]string
	idempotent                                     bool
	requiredAPIScope                               []string
	pin                                            ScriptRunPin
	workflow                                       *WorkflowOrigin
	timeout                                        time.Duration // the script's declared timeout; zero means the default
}

// newScriptExecution builds the queue entry of one device. Every entry carries the
// pin. An operator run (a pin without guard and no workflow) also records the
// operator on it and keeps the requiredAPIScope it was queued with, narrowed at
// dispatch to the version's list (WithPin). A grant run carries the guard reference
// instead, is never stamped with an operator principal, and holds what the
// version's list allows at each dispatch (WithPinScriptScope). A workflow step is
// not stamped either: its scope is decided at each dispatch from the script
// version's list and the workflow version's list (WithPinStepScope).
func newScriptExecution(spec scriptExecutionSpec) *scriptmodule.QueuedExecution {
	meta := map[string]interface{}{
		"workflow_run_id": spec.runID,
		"job_id":          spec.jobID,
		"tenant_id":       spec.tenantID,
	}
	if spec.idempotent {
		meta["idempotent"] = true
	}
	if spec.workflow != nil {
		meta["workflow_execution_id"] = spec.workflow.ExecutionID
		meta["workflow_name"] = spec.workflow.Name
	} else if !spec.pin.guarded() {
		stampOperatorPrincipal(meta, spec.createdBy)
	}
	if len(spec.requiredAPIScope) > 0 {
		meta["required_api_scope"] = spec.requiredAPIScope
	}
	// Every entry records the run's origin (Epic #6900): the dispatcher sends it only
	// while that origin is live, and its relay grant carries it.
	qe := (&scriptmodule.QueuedExecution{
		ExecutionID:   spec.executionID,
		ScriptRef:     spec.scriptRef,
		ScriptVersion: spec.pin.Version,
		Shell:         spec.shell,
		Parameters:    spec.params,
		Metadata:      meta,
		Timeout:       spec.timeout,
	}).WithOrigin(spec.pin.Origin)
	switch {
	case spec.workflow != nil:
		return qe.WithPinStepScope(spec.pin.OwnerTenant, spec.pin.Version, spec.pin.ApprovalHash, spec.workflow.ListVersion)
	case spec.pin.guarded():
		// A grant run acts with its script version's list like any other run: its
		// relay scope is decided from that list at every dispatch (Epic #6900).
		return qe.WithPinScriptScope(spec.pin.OwnerTenant, spec.pin.Version, spec.pin.ApprovalHash).
			WithGuard(spec.pin.GuardRunID, spec.pin.GuardGrantID)
	}
	return qe.WithPin(spec.pin.OwnerTenant, spec.pin.Version, spec.pin.ApprovalHash)
}
