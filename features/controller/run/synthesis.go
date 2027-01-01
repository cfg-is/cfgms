// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package run

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/cfgis/cfgms/features/controller/fleet"
	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
)

// CommandSignature is the operator signature over inline ad-hoc content. It is
// carried unchanged from the authenticated HTTP request to steward verification.
//
// Algorithm, Value and PublicKey are the X.509 credential; the WebAuthn fields are
// the passkey assertion and the roster manifest a steward needs to verify it. A
// steward action carries exactly one of the two.
type CommandSignature struct {
	Algorithm string
	Value     string
	PublicKey string

	WebAuthnAuthenticatorData string
	WebAuthnClientDataJSON    string
	WebAuthnSignature         string
	WebAuthnCredentialID      string
	WebAuthnManifest          string
}

// HasProof reports whether the signature carries a complete X.509 or WebAuthn
// operator credential.
func (c *CommandSignature) HasProof() bool {
	if c == nil {
		return false
	}
	x509 := c.Algorithm != "" && c.Value != "" && c.PublicKey != ""
	webauthn := c.WebAuthnAuthenticatorData != "" && c.WebAuthnClientDataJSON != "" &&
		c.WebAuthnSignature != "" && c.WebAuthnCredentialID != ""
	return x509 || webauthn
}

// validateWebAuthn refuses a signature that carries only part of the WebAuthn set, and
// a complete WebAuthn signature for which some device has no roster manifest.
func (c *CommandSignature) validateWebAuthn(devices []fleet.StewardResult, manifests map[string]string) error {
	fields := []string{c.WebAuthnAuthenticatorData, c.WebAuthnClientDataJSON, c.WebAuthnSignature, c.WebAuthnCredentialID}
	set := 0
	for _, f := range fields {
		if f != "" {
			set++
		}
	}
	if set == 0 && c.WebAuthnManifest == "" {
		return nil
	}
	if set != len(fields) {
		return errors.New("incomplete webauthn operator proof")
	}
	for _, device := range devices {
		if manifests[device.ID] == "" {
			return fmt.Errorf("no webauthn manifest for device %s", device.ID)
		}
	}
	return nil
}

// queuedRef identifies one execution a synthesis queued, so a rollback can cancel it.
type queuedRef struct{ deviceID, executionID string }

// synthesisProgress records what a synthesis has created so far for a run.
type synthesisProgress struct {
	jobIDs []string
	queued []queuedRef
	// deduplicated is set once enqueueJob has ended a job as a duplicate.
	deduplicated bool
}

// rollbackSynthesis undoes a partly queued run: it cancels every execution queued
// for the run, marks every job created for it cancelled and marks the run failed.
// Every step is attempted even when an earlier one fails; the returned error is
// cause joined with each rollback failure.
func rollbackSynthesis(manager *Manager, executionQueue *scriptmodule.ExecutionQueue, runID string, progress *synthesisProgress, cause error) error {
	errs := []error{cause}
	for _, q := range progress.queued {
		if err := executionQueue.CancelExecution(q.deviceID, q.executionID); err != nil {
			errs = append(errs, fmt.Errorf("rollback: cancel execution %s for device %s: %w", q.executionID, q.deviceID, err))
		}
	}
	for _, jobID := range progress.jobIDs {
		if err := manager.store.UpdateJobStatus(jobID, JobStatusCancelled, ""); err != nil {
			errs = append(errs, fmt.Errorf("rollback: cancel job %s: %w", jobID, err))
		}
	}
	if err := manager.store.UpdateRunStatus(runID, RunStatusFailed); err != nil {
		errs = append(errs, fmt.Errorf("rollback: mark run %s failed: %w", runID, err))
	}
	return errors.Join(errs...)
}

// enqueue queues one execution through queue (the queue entry its caller is
// allowed: QueueExecution for an inline command or a steward action,
// QueueStepExecution for a workflow script step) and records it in progress. An
// execution the queue already holds (ErrDuplicateExecution) is not an error: it
// is reported as duplicate and not recorded, so a rollback never cancels an entry
// this synthesis did not queue. An inline command is a duplicate only when its
// device, text, shell and parameters are the same (the queue's key). An inline
// command run and a library script step end the job of a duplicate (enqueueJob);
// a steward action run leaves it as it is.
func (p *synthesisProgress) enqueue(deviceID, executionID string, queue func() error) (duplicate bool, err error) {
	if err := queue(); err != nil {
		if errors.Is(err, scriptmodule.ErrDuplicateExecution) {
			return true, nil
		}
		return false, err
	}
	p.queued = append(p.queued, queuedRef{deviceID: deviceID, executionID: executionID})
	return false, nil
}

// enqueueJob is enqueue for the execution of job jobID, ending the job of a
// duplicate at once: it is cancelled with result code "deduplicated"
// (Manager.markJobDeduplicated), and start then recomputes the run. A failure to
// record that is returned, and its caller rolls the run back.
func (p *synthesisProgress) enqueueJob(manager *Manager, deviceID, jobID, executionID string, queue func() error) error {
	duplicate, err := p.enqueue(deviceID, executionID, queue)
	if err != nil || !duplicate {
		return err
	}
	p.deduplicated = true
	if err := manager.markJobDeduplicated(jobID); err != nil {
		return fmt.Errorf("already queued: %w", err)
	}
	return nil
}

// start moves the run to running once every device is queued. A de-duplicated
// job is already terminal, so the run may be finished: it is recomputed, and a
// run whose every job was de-duplicated ends cancelled here.
func (p *synthesisProgress) start(manager *Manager, runID string) error {
	if err := manager.store.UpdateRunStatus(runID, RunStatusRunning); err != nil {
		return fmt.Errorf("update run status: %w", err)
	}
	if p.deduplicated {
		return manager.refreshRun(runID)
	}
	return nil
}

// stampOperatorPrincipal records the operator who created the run on a queue
// entry's metadata, so the dispatcher sends it with the operator-origin marker
// (Issue #5665). A run with no operator (createdBy empty) is left unmarked.
func stampOperatorPrincipal(metadata map[string]interface{}, createdBy string) {
	if createdBy != "" {
		metadata[scriptmodule.MetaOperatorPrincipal] = createdBy
	}
}

// SynthesizeCommandRun resolves matching devices and creates a RunRecord plus one
// JobRecord per device for an inline (ad-hoc) script. Inline content is stored in
// QueuedExecution.Metadata["inline_script_content"]; actual delivery to the steward
// is handled by the dispatcher.
//
// Runtime params are resolved per-device via ResolveParams. Inline scripts have no
// declared parameters, so DNA bindings do not apply and runtimeParams are passed
// through unchanged.
//
// targets, nonce, and expiresAt (Issue #3694) are the operator's signed
// operatorpayload.Envelope coordinates, forwarded into QueuedExecution.Metadata
// unmodified alongside commandSignature so the dispatcher can pass them on to the
// steward, which independently verifies target membership, expiry, and nonce replay.
func SynthesizeCommandRun(
	ctx context.Context,
	manager *Manager,
	executionQueue *scriptmodule.ExecutionQueue,
	fleetQuery fleet.FleetQuery,
	tenantID, createdBy string,
	filter fleet.Filter,
	inlineContent string,
	shell scriptmodule.ShellType,
	params map[string]string,
	commandSignature *CommandSignature,
	targets []string,
	nonce string,
	expiresAt time.Time,
	timeout time.Duration,
) (string, error) {
	filter.TenantID = tenantID
	devices, err := fleetQuery.Search(ctx, filter)
	if err != nil {
		return "", fmt.Errorf("synthesize command run: fleet search: %w", err)
	}
	return SynthesizeCommandRunForDevices(ctx, manager, executionQueue, fleet.OnlyReachable(devices), tenantID, createdBy, filter,
		inlineContent, shell, params, commandSignature, nil, targets, nonce, expiresAt, timeout)
}

// SynthesizeCommandRunForDevices is SynthesizeCommandRun over an already-resolved
// device list: the caller that authorized exactly these devices dispatches
// exactly these devices, with no second fleet search in between (Issue #4554).
// filter is recorded on the run for display only.
//
// manifests maps a device ID to the WebAuthn roster manifest that device verifies a
// WebAuthn commandSignature against; it is unused for an X.509 signature. A WebAuthn
// signature with no manifest for some device, or a signature carrying a partial
// WebAuthn set, is refused before anything is written.
func SynthesizeCommandRunForDevices(
	ctx context.Context,
	manager *Manager,
	executionQueue *scriptmodule.ExecutionQueue,
	devices []fleet.StewardResult,
	tenantID, createdBy string,
	filter fleet.Filter,
	inlineContent string,
	shell scriptmodule.ShellType,
	params map[string]string,
	commandSignature *CommandSignature,
	manifests map[string]string,
	targets []string,
	nonce string,
	expiresAt time.Time,
	timeout time.Duration,
) (string, error) {
	if commandSignature != nil {
		if err := commandSignature.validateWebAuthn(devices, manifests); err != nil {
			return "", fmt.Errorf("synthesize command run: %w", err)
		}
	}
	filter.TenantID = tenantID

	runID := uuid.New().String()
	now := time.Now().UTC()

	run := &RunRecord{
		RunID:         runID,
		TenantID:      tenantID,
		CreatedBy:     createdBy,
		CreatedAt:     now,
		Status:        RunStatusPending,
		Filter:        filter,
		InlineContent: inlineContent,
		Shell:         shell,
		JobCount:      len(devices),
	}
	if err := manager.store.CreateRun(run); err != nil {
		return "", fmt.Errorf("synthesize command run: create run: %w", err)
	}

	progress := &synthesisProgress{}
	for _, device := range devices {
		jobID := uuid.New().String()
		executionID := uuid.New().String()

		job := &JobRecord{
			JobID:       jobID,
			RunID:       runID,
			DeviceID:    device.ID,
			ExecutionID: executionID,
			Status:      JobStatusPending,
			CreatedAt:   now,
		}
		progress.jobIDs = append(progress.jobIDs, jobID)
		if err := manager.store.CreateJob(job); err != nil {
			return "", rollbackSynthesis(manager, executionQueue, runID, progress, fmt.Errorf("synthesize command run: create job for device %s: %w", device.ID, err))
		}

		// Inline scripts have no declared parameters; nil metadata means ResolveParams
		// passes runtime params through unchanged.
		resolved, err := scriptmodule.ResolveParams(nil, nil, params, device.DNAAttributes)
		if err != nil {
			return "", rollbackSynthesis(manager, executionQueue, runID, progress, fmt.Errorf("synthesize command run: resolve params for device %s: %w", device.ID, err))
		}

		metadata := map[string]interface{}{
			"workflow_run_id":       runID,
			"job_id":                jobID,
			"inline_script_content": inlineContent,
			// The job records when the command is sent and is closed when the
			// queue entry expires.
			scriptmodule.MetaJobSendTracked: true,
		}
		stampOperatorPrincipal(metadata, createdBy)
		if commandSignature != nil {
			stampCommandSignature(metadata, commandSignature, manifests[device.ID], targets, nonce, expiresAt)
		}

		qe := &scriptmodule.QueuedExecution{
			ExecutionID: executionID,
			Shell:       shell,
			Parameters:  resolved,
			Metadata:    metadata,
			Timeout:     timeout,
		}
		if err := progress.enqueueJob(manager, device.ID, jobID, qe.ExecutionID, func() error { return executionQueue.QueueExecution(device.ID, qe) }); err != nil {
			return "", rollbackSynthesis(manager, executionQueue, runID, progress, fmt.Errorf("synthesize command run: enqueue for device %s: %w", device.ID, err))
		}
	}

	if err := progress.start(manager, runID); err != nil {
		return "", rollbackSynthesis(manager, executionQueue, runID, progress, fmt.Errorf("synthesize command run: %w", err))
	}

	return runID, nil
}

// stampCommandSignature forwards the operator's signature proof, the device's
// WebAuthn roster manifest, the signed target list, the nonce and the expiry into
// a queue entry's metadata unmodified, so whichever node dispatches the entry
// sends exactly what the operator signed.
func stampCommandSignature(metadata map[string]interface{}, sig *CommandSignature, manifest string, targets []string, nonce string, expiresAt time.Time) {
	metadata["signature_algorithm"] = sig.Algorithm
	metadata["signature_value"] = sig.Value
	metadata["signature_public_key"] = sig.PublicKey
	for key, value := range map[string]string{
		"webauthn_authenticator_data": sig.WebAuthnAuthenticatorData,
		"webauthn_client_data_json":   sig.WebAuthnClientDataJSON,
		"webauthn_signature":          sig.WebAuthnSignature,
		"webauthn_credential_id":      sig.WebAuthnCredentialID,
		"webauthn_manifest":           manifest,
	} {
		if value != "" {
			metadata[key] = value
		}
	}
	metadata["targets"] = targets
	metadata["nonce"] = nonce
	metadata["expires_at"] = expiresAt.UTC().Format(time.RFC3339)
}

// SynthesizeActionRunForDevices creates a steward-action RunRecord plus one
// JobRecord per device, each backed by a QueuedExecution of kind steward_action
// (Issue #4625). Like SynthesizeCommandRunForDevices it takes the already-authorized
// device list and the operator's CommandSignature, and forwards the proof, nonce,
// expiry and targets into the queue entry Metadata unmodified so whichever
// node dispatches the entry sends exactly what the operator signed. The
// controller never re-signs or strips that envelope.
//
// Each entry expires after scriptmodule.StewardActionTTL — a stale "stop service"
// must not fire when a steward reconnects later — and carries
// scriptmodule.StewardActionTimeout, so a steward that never reports releases
// its device slot instead of blocking the device's other runs.
func SynthesizeActionRunForDevices(
	_ context.Context,
	manager *Manager,
	executionQueue *scriptmodule.ExecutionQueue,
	devices []fleet.StewardResult,
	tenantID, createdBy string,
	filter fleet.Filter,
	action scriptmodule.StewardActionSpec,
	commandSignature *CommandSignature,
	targets []string,
	nonce string,
	expiresAt time.Time,
) (string, error) {
	if !commandSignature.HasProof() {
		return "", errors.New("synthesize action run: operator proof is required")
	}
	actionJSON, err := json.Marshal(action)
	if err != nil {
		return "", fmt.Errorf("synthesize action run: marshal action: %w", err)
	}
	filter.TenantID = tenantID

	runID := uuid.New().String()
	now := time.Now().UTC()

	run := &RunRecord{
		RunID:      runID,
		TenantID:   tenantID,
		CreatedBy:  createdBy,
		CreatedAt:  now,
		Status:     RunStatusPending,
		Filter:     filter,
		JobCount:   len(devices),
		Kind:       RunKindStewardAction,
		ActionJSON: actionJSON,
	}
	if err := manager.store.CreateRun(run); err != nil {
		return "", fmt.Errorf("synthesize action run: create run: %w", err)
	}

	progress := &synthesisProgress{}
	for _, device := range devices {
		jobID := uuid.New().String()
		executionID := uuid.New().String()

		job := &JobRecord{
			JobID:       jobID,
			RunID:       runID,
			DeviceID:    device.ID,
			ExecutionID: executionID,
			Status:      JobStatusPending,
			CreatedAt:   now,
		}
		progress.jobIDs = append(progress.jobIDs, jobID)
		if err := manager.store.CreateJob(job); err != nil {
			return "", rollbackSynthesis(manager, executionQueue, runID, progress, fmt.Errorf("synthesize action run: create job for device %s: %w", device.ID, err))
		}

		metadata := map[string]interface{}{
			"workflow_run_id": runID,
			"job_id":          jobID,
			"tenant_id":       tenantID,
			"created_by":      createdBy, // read back to attribute the completion audit event
			"targets":         targets,
			"nonce":           nonce,
			"expires_at":      expiresAt.UTC().Format(time.RFC3339),
		}
		stampOperatorPrincipal(metadata, createdBy)
		for key, value := range map[string]string{
			"signature_algorithm":         commandSignature.Algorithm,
			"signature_value":             commandSignature.Value,
			"signature_public_key":        commandSignature.PublicKey,
			"webauthn_authenticator_data": commandSignature.WebAuthnAuthenticatorData,
			"webauthn_client_data_json":   commandSignature.WebAuthnClientDataJSON,
			"webauthn_signature":          commandSignature.WebAuthnSignature,
			"webauthn_credential_id":      commandSignature.WebAuthnCredentialID,
			"webauthn_manifest":           commandSignature.WebAuthnManifest,
		} {
			if value != "" {
				metadata[key] = value
			}
		}

		spec := action
		qe := &scriptmodule.QueuedExecution{
			ExecutionID: executionID,
			Kind:        scriptmodule.QueueKindStewardAction,
			Action:      &spec,
			Timeout:     scriptmodule.StewardActionTimeout,
			QueuedAt:    now,
			ExpiresAt:   now.Add(scriptmodule.StewardActionTTL),
			Metadata:    metadata,
		}
		if _, err := progress.enqueue(device.ID, qe.ExecutionID, func() error { return executionQueue.QueueExecution(device.ID, qe) }); err != nil {
			return "", rollbackSynthesis(manager, executionQueue, runID, progress, fmt.Errorf("synthesize action run: enqueue for device %s: %w", device.ID, err))
		}
	}

	if err := manager.store.UpdateRunStatus(runID, RunStatusRunning); err != nil {
		return "", rollbackSynthesis(manager, executionQueue, runID, progress, fmt.Errorf("synthesize action run: update run status: %w", err))
	}

	return runID, nil
}
