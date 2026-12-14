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

// enqueue queues qe for deviceID and records it in progress. An execution the
// queue already holds (ErrDuplicateExecution) is not an error and is not
// recorded, so a rollback never cancels an entry this synthesis did not queue.
func (p *synthesisProgress) enqueue(executionQueue *scriptmodule.ExecutionQueue, deviceID string, qe *scriptmodule.QueuedExecution) error {
	if err := executionQueue.QueueExecution(deviceID, qe); err != nil {
		if errors.Is(err, scriptmodule.ErrDuplicateExecution) {
			return nil
		}
		return err
	}
	p.queued = append(p.queued, queuedRef{deviceID: deviceID, executionID: qe.ExecutionID})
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

// SynthesizeScriptRun resolves matching devices from the fleet and creates a
// RunRecord plus one JobRecord per device, each backed by a QueuedExecution.
// It returns the new run ID so callers can redirect to GET /runs/{run_id}.
//
// The filter is tenant-scoped: filter.TenantID is always overwritten with tenantID
// so that a principal cannot target devices outside its own tenant.
//
// pin is the operator pin: every queued command carries it and the run and job
// records hold its version and content hash. A pin that is incomplete or carries a
// guard field is refused before anything is created.
//
// runtimeParams are operator-supplied overrides. scriptMeta (optional) and
// paramPlatformBindings (optional) drive per-device parameter resolution via
// ResolveParams; when scriptMeta is nil the runtime params are used as-is.
//
// requiredAPIScope is the effective permission list of the exact version pin names,
// read by the caller from that version's stored list (Issue #6900). When non-empty
// it is threaded into QueuedExecution.Metadata["required_api_scope"] so the
// dispatcher can create a JIT relay grant at dispatch time (Issue #1675).
func SynthesizeScriptRun(
	ctx context.Context,
	manager *Manager,
	executionQueue *scriptmodule.ExecutionQueue,
	fleetQuery fleet.FleetQuery,
	tenantID, createdBy string,
	filter fleet.Filter,
	scriptRef string,
	pin ScriptRunPin,
	shell scriptmodule.ShellType,
	runtimeParams map[string]string,
	scriptMeta *scriptmodule.ScriptMetadata,
	paramPlatformBindings map[string]string,
	requiredAPIScope []string,
) (string, error) {
	if err := validateOperatorPin(pin); err != nil {
		return "", err
	}
	filter.TenantID = tenantID
	devices, err := fleetQuery.Search(ctx, filter)
	if err != nil {
		return "", fmt.Errorf("synthesize script run: fleet search: %w", err)
	}
	return SynthesizeScriptRunForDevices(ctx, manager, executionQueue, devices, tenantID, createdBy, filter,
		scriptRef, pin, shell, runtimeParams, scriptMeta, paramPlatformBindings, requiredAPIScope)
}

// SynthesizeScriptRunForDevices is SynthesizeScriptRun over an already-resolved
// device list: the caller that authorized exactly these devices dispatches
// exactly these devices, with no second fleet search in between (Issue #4554).
// filter is recorded on the run for display only.
func SynthesizeScriptRunForDevices(
	ctx context.Context,
	manager *Manager,
	executionQueue *scriptmodule.ExecutionQueue,
	devices []fleet.StewardResult,
	tenantID, createdBy string,
	filter fleet.Filter,
	scriptRef string,
	pin ScriptRunPin,
	shell scriptmodule.ShellType,
	runtimeParams map[string]string,
	scriptMeta *scriptmodule.ScriptMetadata,
	paramPlatformBindings map[string]string,
	requiredAPIScope []string,
) (string, error) {
	if err := validateOperatorPin(pin); err != nil {
		return "", err
	}
	return synthesizeScriptRun(ctx, manager, executionQueue, devices, tenantID, createdBy, filter,
		scriptRef, shell, runtimeParams, scriptMeta, paramPlatformBindings, requiredAPIScope, pin)
}

// ScriptRunPin binds a synthesized run to the library object it delivers. OwnerTenant,
// Version and ApprovalHash pin every queued command to exactly that owner-library
// version; ContentHash is the library's content hash of that version (not the
// approval hash) and is recorded on the run and its jobs; RequestedVersion is the
// version the operator named (the run route requires one), empty on a grant run. A pin
// without guard fields is an operator run; with both GuardRunID and GuardGrantID
// it is a grant run (ADR-036), and the guard reference is what the queue re-checks
// at dequeue and before dispatch.
type ScriptRunPin struct {
	OwnerTenant      string
	Version          string
	ApprovalHash     string
	ContentHash      string
	RequestedVersion string
	GuardRunID       string
	GuardGrantID     string
}

func (p ScriptRunPin) complete() bool {
	return p.OwnerTenant != "" && p.Version != "" && p.ApprovalHash != "" && p.ContentHash != ""
}

// guarded reports whether the pin names any part of a guard reference. Half a
// reference counts: such a pin is never treated as an operator run.
func (p ScriptRunPin) guarded() bool {
	return p.GuardRunID != "" || p.GuardGrantID != ""
}

func validateOperatorPin(pin ScriptRunPin) error {
	if !pin.complete() || pin.guarded() {
		return errors.New("synthesize script run: an operator run needs a pin with owner tenant, version, approval hash and content hash, and no guard")
	}
	return nil
}

// SynthesizeScriptRunForDevicesPinned is SynthesizeScriptRunForDevices for a run
// started under an automation grant: every queued command carries pin (the
// evaluated owner tenant, version and approval hash) and the guard reference. The
// run is not stamped with an operator principal, since a grant is not an operator
// and must not pass the locked-steward operator gate. A pin missing any field,
// including ContentHash, is refused before anything is created.
func SynthesizeScriptRunForDevicesPinned(
	ctx context.Context,
	manager *Manager,
	executionQueue *scriptmodule.ExecutionQueue,
	devices []fleet.StewardResult,
	tenantID, createdBy string,
	filter fleet.Filter,
	scriptRef string,
	shell scriptmodule.ShellType,
	runtimeParams map[string]string,
	scriptMeta *scriptmodule.ScriptMetadata,
	pin ScriptRunPin,
) (string, error) {
	if !pin.complete() || pin.GuardRunID == "" || pin.GuardGrantID == "" {
		return "", errors.New("synthesize script run: a pinned run needs owner tenant, version, approval hash, content hash, run id and grant id")
	}
	return synthesizeScriptRun(ctx, manager, executionQueue, devices, tenantID, createdBy, filter,
		scriptRef, shell, runtimeParams, scriptMeta, nil, nil, pin)
}

// synthesizeScriptRun is the shared body of the operator and grant runs; pin has
// been validated by the caller.
func synthesizeScriptRun(
	ctx context.Context,
	manager *Manager,
	executionQueue *scriptmodule.ExecutionQueue,
	devices []fleet.StewardResult,
	tenantID, createdBy string,
	filter fleet.Filter,
	scriptRef string,
	shell scriptmodule.ShellType,
	runtimeParams map[string]string,
	scriptMeta *scriptmodule.ScriptMetadata,
	paramPlatformBindings map[string]string,
	requiredAPIScope []string,
	pin ScriptRunPin,
) (string, error) {
	filter.TenantID = tenantID

	// Resolve every device's parameters before creating anything, so a resolution
	// failure leaves no run, job or queued execution behind.
	resolvedByDevice, err := resolveDeviceParams(devices, scriptMeta, paramPlatformBindings, runtimeParams)
	if err != nil {
		return "", err
	}

	runID := uuid.New().String()
	now := time.Now().UTC()

	run := &RunRecord{
		RunID:                  runID,
		TenantID:               tenantID,
		CreatedBy:              createdBy,
		CreatedAt:              now,
		Status:                 RunStatusPending,
		Filter:                 filter,
		ScriptRef:              scriptRef,
		ScriptVersion:          pin.Version,
		ScriptHash:             pin.ContentHash,
		ScriptVersionRequested: pin.RequestedVersion,
		Shell:                  shell,
		JobCount:               len(devices),
	}
	if err := manager.store.CreateRun(run); err != nil {
		return "", fmt.Errorf("synthesize script run: create run: %w", err)
	}

	idempotent := scriptMeta != nil && scriptMeta.Idempotent
	var declaredTimeout time.Duration
	if scriptMeta != nil {
		declaredTimeout = scriptMeta.Timeout
	}

	progress := &synthesisProgress{}
	for _, device := range devices {
		jobID := uuid.New().String()
		executionID := uuid.New().String()

		job := &JobRecord{
			JobID:         jobID,
			RunID:         runID,
			DeviceID:      device.ID,
			ExecutionID:   executionID,
			Status:        JobStatusPending,
			CreatedAt:     now,
			ScriptVersion: pin.Version,
			ScriptHash:    pin.ContentHash,
		}
		progress.jobIDs = append(progress.jobIDs, jobID)
		if err := manager.store.CreateJob(job); err != nil {
			return "", rollbackSynthesis(manager, executionQueue, runID, progress, fmt.Errorf("synthesize script run: create job for device %s: %w", device.ID, err))
		}

		qe := newScriptExecution(scriptExecutionSpec{
			executionID: executionID, runID: runID, jobID: jobID, tenantID: tenantID, createdBy: createdBy,
			scriptRef: scriptRef, shell: shell, params: resolvedByDevice[device.ID],
			idempotent: idempotent, requiredAPIScope: requiredAPIScope, pin: pin,
			timeout: declaredTimeout,
		})
		if err := progress.enqueue(executionQueue, device.ID, qe); err != nil {
			return "", rollbackSynthesis(manager, executionQueue, runID, progress, fmt.Errorf("synthesize script run: enqueue for device %s: %w", device.ID, err))
		}
	}

	if err := manager.store.UpdateRunStatus(runID, RunStatusRunning); err != nil {
		return "", rollbackSynthesis(manager, executionQueue, runID, progress, fmt.Errorf("synthesize script run: update run status: %w", err))
	}

	return runID, nil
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
	timeout                                        time.Duration // the script's declared timeout; zero means the default
}

// newScriptExecution builds the queue entry of one device. Every entry carries the
// pin; an operator run (a pin without guard) also records the operator on it and
// keeps the requiredAPIScope it was queued with, narrowed at dispatch to the
// version's list (WithPin). A grant run carries the guard reference instead, is
// never stamped with an operator principal, and holds what the version's list
// allows at each dispatch (WithPinScriptScope).
func newScriptExecution(spec scriptExecutionSpec) *scriptmodule.QueuedExecution {
	meta := map[string]interface{}{
		"workflow_run_id": spec.runID,
		"job_id":          spec.jobID,
		"tenant_id":       spec.tenantID,
	}
	if spec.idempotent {
		meta["idempotent"] = true
	}
	if !spec.pin.guarded() {
		stampOperatorPrincipal(meta, spec.createdBy)
	}
	if len(spec.requiredAPIScope) > 0 {
		meta["required_api_scope"] = spec.requiredAPIScope
	}
	qe := &scriptmodule.QueuedExecution{
		ExecutionID:   spec.executionID,
		ScriptRef:     spec.scriptRef,
		ScriptVersion: spec.pin.Version,
		Shell:         spec.shell,
		Parameters:    spec.params,
		Metadata:      meta,
		Timeout:       spec.timeout,
	}
	if spec.pin.guarded() {
		// A grant run acts with its script version's list like any other run: its
		// relay scope is decided from that list at every dispatch (Epic #6900).
		return qe.WithPinScriptScope(spec.pin.OwnerTenant, spec.pin.Version, spec.pin.ApprovalHash).
			WithGuard(spec.pin.GuardRunID, spec.pin.GuardGrantID)
	}
	return qe.WithPin(spec.pin.OwnerTenant, spec.pin.Version, spec.pin.ApprovalHash)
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
	return SynthesizeCommandRunForDevices(ctx, manager, executionQueue, devices, tenantID, createdBy, filter,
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
		if err := progress.enqueue(executionQueue, device.ID, qe); err != nil {
			return "", rollbackSynthesis(manager, executionQueue, runID, progress, fmt.Errorf("synthesize command run: enqueue for device %s: %w", device.ID, err))
		}
	}

	if err := manager.store.UpdateRunStatus(runID, RunStatusRunning); err != nil {
		return "", rollbackSynthesis(manager, executionQueue, runID, progress, fmt.Errorf("synthesize command run: update run status: %w", err))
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
		if err := progress.enqueue(executionQueue, device.ID, qe); err != nil {
			return "", rollbackSynthesis(manager, executionQueue, runID, progress, fmt.Errorf("synthesize action run: enqueue for device %s: %w", device.ID, err))
		}
	}

	if err := manager.store.UpdateRunStatus(runID, RunStatusRunning); err != nil {
		return "", rollbackSynthesis(manager, executionQueue, runID, progress, fmt.Errorf("synthesize action run: update run status: %w", err))
	}

	return runID, nil
}
