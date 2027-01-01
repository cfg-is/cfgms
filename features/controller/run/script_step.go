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
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// ScriptStep is one run of a pinned library script version on resolved devices,
// started by the script step of a workflow execution: the only way a library
// script is queued (Epic #6900: one way in).
type ScriptStep struct {
	// Step is the capability of the workflow script step that starts the run
	// (scriptmodule.NewStepCapability); without it nothing is created or queued.
	Step scriptmodule.StepCapability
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
	// Pin binds every queued command to the library version (see ScriptRunPin).
	Pin ScriptRunPin
	// Workflow is the workflow execution whose script step starts the run.
	Workflow *WorkflowOrigin
	// OperatorPrincipal is the person whose run now of a script's one-step workflow
	// this is; the queue entries record it and the dispatcher sends them with the
	// operator-origin marker. Only the workflow script step sets it, from the run's
	// recorded origin; empty for every other run.
	OperatorPrincipal string
	// PersonRun is the person's verified signature over this run (Epic #6900); the
	// queue entries record it (scriptmodule.MetaPersonRunSignature) so a locked
	// target can be sent the proof. Only the workflow run step sets it, under the
	// same condition as OperatorPrincipal; nil for every other run.
	PersonRun *scriptmodule.PersonRunSignature
	// PersonRunManifests are the signed WebAuthn roster manifests of a WebAuthn
	// PersonRun, by device ID: each device's entry records its own.
	PersonRunManifests map[string]string
}

// ScriptRunPin binds a script step's run to the library object it delivers.
// OwnerTenant, Version and ApprovalHash pin every queued command to exactly that
// owner-library version; ContentHash is the library's content hash of that version
// (not the approval hash) and is recorded on the run and its jobs; RequestedVersion
// is the version the step names, recorded on the run.
type ScriptRunPin struct {
	OwnerTenant      string
	Version          string
	ApprovalHash     string
	ContentHash      string
	RequestedVersion string
	// Origin is what started the run (Epic #6900): every queue entry records it, so
	// the dispatcher and the relay check it is still live. Zero records none.
	Origin business.RunOrigin
}

func (p ScriptRunPin) complete() bool {
	return p.OwnerTenant != "" && p.Version != "" && p.ApprovalHash != "" && p.ContentHash != ""
}

// WorkflowOrigin names the workflow execution whose script step starts a run.
type WorkflowOrigin struct {
	// ExecutionID and Name identify the execution; both are recorded on the run.
	ExecutionID, Name string
	// ListVersion is the stored workflow version whose permission list bounds the
	// relay scope (nil: the version names no list).
	ListVersion *scriptmodule.ContentScopeWorkflow
}

// validate refuses a step that is not a complete workflow script step: without
// the step capability it returns scriptmodule.ErrLibraryScriptNeedsStep.
func (s *ScriptStep) validate() error {
	switch {
	case s.Step == scriptmodule.StepCapability{}:
		return fmt.Errorf("start script step: %w", scriptmodule.ErrLibraryScriptNeedsStep)
	case s.Workflow == nil || s.Workflow.ExecutionID == "":
		return fmt.Errorf("start script step: %w: no workflow execution", scriptmodule.ErrLibraryScriptNeedsStep)
	case !s.Pin.complete():
		return errors.New("start script step: the pin needs owner tenant, version, approval hash and content hash")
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

	if err := progress.start(manager, runID); err != nil {
		return "", rollbackSynthesis(manager, executionQueue, runID, progress, fmt.Errorf("synthesize script run: %w", err))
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
	run.WorkflowExecutionID = s.Workflow.ExecutionID
	run.WorkflowName = s.Workflow.Name
	run.SignatureKind = s.signatureKind()
	return run
}

// signatureKind is the kind of the person's signature the run records, under the
// condition personRunFor sends it: business.RunSignatureKindPasskey for a WebAuthn
// proof, business.RunSignatureKindCertificate for an X.509 proof, and empty when
// the run carries no person's signature.
func (s *ScriptStep) signatureKind() string {
	if s.PersonRun == nil || s.OperatorPrincipal == "" {
		return ""
	}
	if s.PersonRun.IsWebAuthn() {
		return business.RunSignatureKindPasskey
	}
	return business.RunSignatureKindCertificate
}

// queueDevice creates the job of one device and queues its execution. When the
// device's queue already holds the same execution not yet sent, nothing is queued
// and the job ends cancelled with result code "deduplicated" (enqueueJob).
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
		executionID: executionID, runID: runID, jobID: jobID, tenantID: s.TenantID,
		scriptRef: s.ScriptRef, shell: s.Shell, params: params, pin: s.Pin, workflow: s.Workflow, operatorPrincipal: s.OperatorPrincipal,
		personRun: s.personRunFor(device.ID),
	}
	if s.ScriptMeta != nil {
		spec.idempotent = s.ScriptMeta.Idempotent
		spec.timeout = s.ScriptMeta.Timeout
	}
	qe := newScriptExecution(spec)
	if err := progress.enqueueJob(manager, device.ID, jobID, qe.ExecutionID, func() error {
		return executionQueue.QueueStepExecution(s.Step, device.ID, qe)
	}); err != nil {
		return fmt.Errorf("synthesize script run: enqueue for device %s: %w", device.ID, err)
	}
	return nil
}

// personRunFor is the person run signature device's entry records: PersonRun with
// the device's own WebAuthn manifest. nil when the run carries none.
func (s *ScriptStep) personRunFor(deviceID string) *scriptmodule.PersonRunSignature {
	if s.PersonRun == nil || s.OperatorPrincipal == "" {
		return nil
	}
	sig := *s.PersonRun
	sig.WebAuthnManifest = s.PersonRunManifests[deviceID]
	return &sig
}

// resolveDeviceParams resolves the parameters of every device, failing on the first
// device whose parameters cannot be resolved.
func resolveDeviceParams(devices []fleet.StewardResult, scriptMeta *scriptmodule.ScriptMetadata, paramPlatformBindings, runtimeParams map[string]string) (map[string]map[string]string, error) {
	resolvedByDevice := make(map[string]map[string]string, len(devices))
	for _, device := range devices {
		resolved, err := scriptmodule.ResolveDeviceParams(scriptMeta, paramPlatformBindings, runtimeParams,
			scriptmodule.DeviceDNA{Attributes: device.DNAAttributes, Unread: device.DNAUnread, TagsUnread: device.TagsUnread})
		if err != nil {
			return nil, fmt.Errorf("synthesize script run: resolve params for device %s: %w", device.ID, err)
		}
		resolvedByDevice[device.ID] = resolved
	}
	return resolvedByDevice, nil
}

// scriptExecutionSpec is what one queued script execution of a script step's run
// is built from.
type scriptExecutionSpec struct {
	executionID, runID, jobID, tenantID string
	scriptRef                           string
	shell                               scriptmodule.ShellType
	params                              map[string]string
	idempotent                          bool
	pin                                 ScriptRunPin
	workflow                            *WorkflowOrigin
	operatorPrincipal                   string
	personRun                           *scriptmodule.PersonRunSignature
	timeout                             time.Duration // the script's declared timeout; zero means the default
}

// newScriptExecution builds the queue entry of one device. Every entry carries the
// pin and the run's origin, and is stamped with an operator principal only for a
// person's run now of a script-run workflow (ScriptStep.OperatorPrincipal): its
// scope is decided at each dispatch from the script version's list and the
// workflow version's list (WithPinStepScope).
func newScriptExecution(spec scriptExecutionSpec) *scriptmodule.QueuedExecution {
	meta := map[string]interface{}{
		"workflow_run_id":       spec.runID,
		"job_id":                spec.jobID,
		"tenant_id":             spec.tenantID,
		"workflow_execution_id": spec.workflow.ExecutionID,
		"workflow_name":         spec.workflow.Name,
		// The job records when the script is sent and is closed when the queue
		// entry expires.
		scriptmodule.MetaJobSendTracked: true,
	}
	if spec.idempotent {
		meta["idempotent"] = true
	}
	stampOperatorPrincipal(meta, spec.operatorPrincipal)
	scriptmodule.StampPersonRunSignature(meta, spec.personRun)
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
	return qe.WithPinStepScope(spec.pin.OwnerTenant, spec.pin.Version, spec.pin.ApprovalHash, spec.workflow.ListVersion)
}
