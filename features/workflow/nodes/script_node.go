// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package nodes

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/cfgis/cfgms/features/controller/fleet"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

var scriptNodeLogger = logging.NewLogger("warn")

// ScriptStepConfig defines configuration for script execution workflow steps
type ScriptStepConfig struct {
	// ScriptID is the ID of the script to execute (from repository)
	ScriptID string `yaml:"script_id,omitempty" json:"script_id,omitempty"`

	// ScriptVersion is the specific version to execute (empty = latest)
	ScriptVersion string `yaml:"script_version,omitempty" json:"script_version,omitempty"`

	// InlineScript allows specifying script content directly
	InlineScript string `yaml:"inline_script,omitempty" json:"inline_script,omitempty"`

	// Shell is the shell type to use
	Shell script.ShellType `yaml:"shell" json:"shell"`

	// Parameters are custom parameters to pass to the script
	Parameters map[string]string `yaml:"parameters,omitempty" json:"parameters,omitempty"`

	// Devices specifies explicit device IDs to run the script on.
	// Takes priority over DeviceFilter when non-empty.
	Devices []string `yaml:"devices,omitempty" json:"devices,omitempty"`

	// DeviceFilter resolves target devices via the fleet package at execution
	// time. Re-evaluated on every Execute call (recurring workflow support).
	// Ignored when Devices is non-empty.
	DeviceFilter *fleet.Filter `yaml:"device_filter,omitempty" json:"device_filter,omitempty"`

	// Timeout for script execution
	Timeout time.Duration `yaml:"timeout,omitempty" json:"timeout,omitempty"`

	// CaptureOutput determines if stdout/stderr should be captured
	CaptureOutput bool `yaml:"capture_output,omitempty" json:"capture_output,omitempty"`

	// ExecutionContext controls which OS user runs the script (system or logged_in_user)
	ExecutionContext script.ExecutionContext `yaml:"execution_context,omitempty" json:"execution_context,omitempty"`

	// WaitForCompletion determines if workflow should wait for script to complete
	WaitForCompletion bool `yaml:"wait_for_completion,omitempty" json:"wait_for_completion,omitempty"`

	// SecretBindings declares parameters that are resolved from the steward
	// secret store at execution time. Secrets are delivered via env vars and
	// never appear in command-line arguments or script block content.
	SecretBindings []script.ParamBinding `yaml:"secret_bindings,omitempty" json:"secret_bindings,omitempty"`

	// TargetInput names the run input holding the device selector of a run step
	// (a script's one-step workflow, workflow.BuildScriptRunWorkflow). The selector
	// selects devices inside the execution's tenant only and never names a tenant.
	TargetInput string `yaml:"target_input,omitempty" json:"target_input,omitempty"`

	// ParameterInputs maps a parameter the script version declares to the run input
	// holding its literal value. A parameter with no value is resolved per device
	// (DNA binding, dna_path, default).
	ParameterInputs map[string]string `yaml:"parameter_inputs,omitempty" json:"parameter_inputs,omitempty"`

	// ScriptApprovalHash is the approval hash of the script version the step pins
	// (workflow.StepConfigScriptApprovalHash), which the built-in one-step workflow of a
	// script carries. A restricted step that carries it runs only the version whose
	// approved decision has exactly this hash (checkPinnedApproval).
	ScriptApprovalHash string `yaml:"script_approval_hash,omitempty" json:"script_approval_hash,omitempty"`

	// OnSuccess defines actions to take on successful execution
	OnSuccess *ScriptActionConfig `yaml:"on_success,omitempty" json:"on_success,omitempty"`

	// OnFailure defines actions to take on failed execution
	OnFailure *ScriptActionConfig `yaml:"on_failure,omitempty" json:"on_failure,omitempty"`
}

// ScriptActionConfig defines actions to take based on script results
type ScriptActionConfig struct {
	// SetVariable sets workflow variables based on script output
	SetVariable map[string]string `yaml:"set_variable,omitempty" json:"set_variable,omitempty"`

	// TriggerWorkflow triggers another workflow
	TriggerWorkflow string `yaml:"trigger_workflow,omitempty" json:"trigger_workflow,omitempty"`

	// SendNotification sends a notification
	SendNotification *NotificationConfig `yaml:"send_notification,omitempty" json:"send_notification,omitempty"`
}

// NotificationConfig defines notification configuration
type NotificationConfig struct {
	// Type is the notification type (email, webhook, slack, etc.)
	Type string `yaml:"type" json:"type"`

	// Recipients are the notification recipients
	Recipients []string `yaml:"recipients" json:"recipients"`

	// Message is the notification message
	Message string `yaml:"message" json:"message"`
}

// ScriptNode implements the workflow.Node interface for script execution
type ScriptNode struct {
	workflow.BaseNode
	config           *ScriptStepConfig
	repository       script.ScriptRepository
	monitor          *script.ExecutionMonitor
	fleetQuery       fleet.FleetQuery
	tenantID         string
	executionQueue   *script.ExecutionQueue
	executionTracker script.ExecutionTracker

	// restricted is non-nil for a script step of a restricted automation
	// execution, set by the engine through the step executor. A restricted node
	// takes only the queue path, runs only a script its approver approved, and
	// refuses every form of script a grant must not reach (see executeRestricted).
	restricted *workflow.RestrictedRun
	approver   workflow.ScriptApprover
	// published is true for a script step of an execution whose workflow version a
	// human published (Publication verified at start), set by the engine through the
	// step executor. A published node takes only the queue path and runs the
	// library script pinned by id and version in its tenant (see executePublished).
	published bool
	// libraryTenant is the tenant whose script library a published node reads and
	// pins its script from: the tenant that owns the published workflow version,
	// which differs from tenantID when an ancestor's version runs in a descendant.
	// Empty means tenantID. Devices are always selected in tenantID.
	libraryTenant string
	// publishedScripts are the library script versions the verified Publication
	// binds, taken from the execution (WorkflowExecution.PublishedScripts), never
	// from step.Config. A published step runs only a script version it finds here
	// whose approval hash still matches (see checkPublishedBinding).
	publishedScripts []workflow.ScriptBinding
	// listVersion is the stored workflow version whose permission list governs the
	// execution (WorkflowExecution.PermissionListVersion), set by the engine
	// through the step executor, never from step.Config; nil when it names none.
	// A published or restricted step pins it with each command: the relay scope is
	// decided at dispatch from the script version's list and this version's list.
	listVersion *script.ContentScopeWorkflow
	// resultWait bounds how long a restricted step waits for the queued results.
	resultWait time.Duration
	// paramBindings reads the admin DNA bindings of a library script's parameters in
	// a tenant. Nil means no bindings.
	paramBindings ParamBindingLookup
	// operatorManifests builds the signed WebAuthn roster manifest a steward
	// verifies a person's WebAuthn run signature against. Nil means a WebAuthn run
	// signature is not recorded on the entries (a locked target then gets nothing).
	operatorManifests OperatorManifestLookup
	// runOrigin is the origin of the run (its run record, Epic #6900), set by the
	// engine through the step executor. Every entry the step queues records it, so the
	// dispatcher and the relay check it is still live.
	runOrigin business.RunOrigin
	// runs records the run a run step starts (controllerrun.StartScriptStep); a run
	// step without it refuses to run. origin names the execution that starts it.
	runs   *controllerrun.Manager
	origin runStepOrigin
	// runInputs is the execution's admitted run-input snapshot
	// (WorkflowExecution.RunInputs): the only source of a run step's targets and
	// parameter values.
	runInputs map[string]interface{}
}

// runStepOrigin is the execution a run step belongs to: its id, its workflow name
// and who started it, set by the step executor from the execution.
type runStepOrigin struct {
	executionID, workflowName, startedBy string
	// startedByKind is what the run record says started the run (a person, an API
	// key, the steward relay, a trigger or a grant).
	startedByKind workflow.RunInitiatorKind
	// recordVersion is the version the run record names: set for a run a caller
	// started, empty for a nested run (a workflow step, error workflow or component).
	recordVersion string
	// publishedHash and publishedVersion are the content hash and version of the
	// stored version the engine admitted and verified (empty when none).
	publishedHash, publishedVersion string
}

// ParamBindingLookup returns the admin-configured DNA key paths bound to a library
// script's parameters (parameter name to DNA path) in tenantID. A nil map means no
// bindings; an error refuses the step, since resolving against a partial binding
// set could hand a device the wrong value.
type ParamBindingLookup func(ctx context.Context, tenantID, scriptID string) (map[string]string, error)

// OperatorManifestLookup builds the signed WebAuthn roster manifest (JSON) the
// steward stewardID verifies an operator's WebAuthn assertion against.
type OperatorManifestLookup func(ctx context.Context, stewardID string) (string, error)

// NewScriptNode creates a new script execution node
func NewScriptNode(id, name string, config *ScriptStepConfig, repository script.ScriptRepository, monitor *script.ExecutionMonitor) *ScriptNode {
	return &ScriptNode{
		BaseNode: workflow.BaseNode{
			ID:   id,
			Type: "script",
			Name: name,
		},
		config:     config,
		repository: repository,
		monitor:    monitor,
	}
}

// resolveDeviceIDs returns the device IDs to target for this execution, scoped to
// n.tenantID — the execution's authenticated tenant, injected via SetTenantID and
// never sourced from execution.Variables or step.Config (Issue #4338).
//
// Priority: explicit Devices > fleet filter. Both paths are verified against the
// fleet, scoped to n.tenantID: a device outside the authenticated tenant is
// dropped from the result, not dispatched to. Both paths share the same
// preconditions (requireTenantAndFleet) — a missing tenant or a missing fleet
// query is an error on either path, never an unverified passthrough of the
// workflow author's device list. A fleet query matching zero devices returns
// (nil, nil) — the caller logs a warning and returns success rather than
// treating this as an error. The filter is re-evaluated on every call to support
// recurring workflows.
//
// There is no localhost fallback. A step whose Devices/DeviceFilter cannot be
// resolved to a target is a configuration error, not an implicit grant of
// in-process execution on the controller host (Issue #4338).
func (n *ScriptNode) resolveDeviceIDs(ctx context.Context) ([]string, error) {
	results, err := n.searchDevices(ctx)
	if err != nil || len(results) == 0 {
		// Zero-match from a filter: not an error — the caller logs a warning and
		// returns success.
		return nil, err
	}
	ids := make([]string, len(results))
	for i, r := range results {
		ids[i] = r.ID
	}
	return ids, nil
}

// searchDevices runs the fleet query for the configured targets, scoped to
// n.tenantID, and returns the matching devices a script can still reach: a
// deregistered or revoked one is never a target (fleet.Reachable).
func (n *ScriptNode) searchDevices(ctx context.Context) ([]fleet.StewardResult, error) {
	switch {
	case len(n.config.Devices) > 0:
		if err := n.requireTenantAndFleet(); err != nil {
			return nil, err
		}
		results, err := n.fleetQuery.Search(ctx, fleet.Filter{TenantID: n.tenantID, IDs: n.config.Devices})
		if err != nil {
			return nil, fmt.Errorf("fleet query failed: %w", err)
		}
		return fleet.OnlyReachable(results), nil

	case n.config.DeviceFilter != nil:
		if err := n.requireTenantAndFleet(); err != nil {
			return nil, err
		}
		// An author-supplied filter.TenantID (step.Config is workflow-author-
		// writable) must name the authenticated tenant exactly. A mismatch is
		// refused; it is never rewritten to n.tenantID, because rewriting would
		// widen a deliberately narrow author scope into the whole tenant.
		filter := *n.config.DeviceFilter
		if filter.TenantID != "" && filter.TenantID != n.tenantID {
			return nil, fmt.Errorf("device_filter tenant_id %q does not match the execution's authenticated tenant", filter.TenantID)
		}
		filter.TenantID = n.tenantID
		selection, err := n.fleetQuery.Resolve(ctx, filter)
		if err != nil {
			return nil, fmt.Errorf("fleet query failed: %w", err)
		}
		reportUndecidedDevices(ctx, n.Name, selection.Undecided)
		return fleet.OnlyReachable(selection.Stewards), nil

	default:
		return nil, fmt.Errorf("no devices or device_filter configured; refusing to execute with no resolvable target")
	}
}

// requireTenantAndFleet enforces the two preconditions every device-resolution
// path depends on for tenant scoping to mean anything (Issue #4338).
//
// An empty tenant is not "no scoping applied", it is scoping REMOVED: an empty
// fleet.Filter.TenantID matches every tenant in the fleet, so resolving devices
// without an authenticated tenant would silently widen the query fleet-wide.
// A nil fleet query is the same failure by a different route — without it there
// is no way to check which tenant a named device belongs to. Both fail closed.
func (n *ScriptNode) requireTenantAndFleet() error {
	if n.tenantID == "" {
		return fmt.Errorf("execution has no authenticated tenant_id; refusing to resolve devices against an unscoped fleet query")
	}
	if n.fleetQuery == nil {
		return fmt.Errorf("no fleet query is available to verify device tenant membership")
	}
	return nil
}

// SetTenantID sets the execution's authenticated tenant (Issue #4338), injected by
// the engine — never sourced from execution.Variables or step.Config.
// resolveDeviceIDs uses it to scope both explicit device lists and DeviceFilter
// queries so a step cannot target another tenant's devices.
func (n *ScriptNode) SetTenantID(tenantID string) {
	n.tenantID = tenantID
}

// Execute implements workflow.Node interface. When the targets left out devices whose
// stored DNA or tags cannot be read, the output data lists them (outputUndecidedDevices).
func (n *ScriptNode) Execute(ctx context.Context, input workflow.NodeInput) (workflow.NodeOutput, error) {
	var undecided []string
	output, err := n.execute(context.WithValue(ctx, undecidedCollectorKey{}, &undecided), input)
	if len(undecided) > 0 {
		if output.Data == nil {
			output.Data = make(map[string]interface{}, 1)
		}
		output.Data[outputUndecidedDevices] = undecided
	}
	return output, err
}

// execute runs the step in the form its configuration asks for.
func (n *ScriptNode) execute(ctx context.Context, input workflow.NodeInput) (workflow.NodeOutput, error) {
	if n.restricted != nil {
		return n.executeRestricted(ctx, input)
	}
	if n.config.readsRunInputs() {
		return n.executeRunStep(ctx, input)
	}
	if n.published {
		return n.executePublished(ctx, input)
	}

	// Resolve devices — re-evaluated on each Execute for recurring workflows.
	devices, err := n.searchDevices(ctx)
	if err != nil {
		err = fmt.Errorf("failed to resolve device IDs: %w", err)
		return workflow.NodeOutput{Success: false, Error: err.Error()}, err
	}
	if len(devices) == 0 {
		// Zero-match from fleet filter: success with warning, no dispatch.
		scriptNodeLogger.Warn("fleet filter matched no devices; skipping script dispatch",
			"node", n.Name)
		return workflow.NodeOutput{
			Success: true,
			Data: map[string]interface{}{
				"warning": "fleet filter matched no devices",
			},
		}, nil
	}

	// A script step runs only through the execution queue: the controller never
	// executes a script itself.
	if n.executionQueue == nil || n.monitor == nil {
		return refuseStep(fmt.Errorf("no execution queue is configured; a script step runs only through the execution queue"))
	}
	return n.executeQueued(ctx, input, devices)
}

// executeQueued enqueues each device. A step naming a library script reads it once
// and pins every entry to that version and to the execution's list version
// (WithPinStepScope): its relay scope is (script list ∩ workflow list) ∪ the script
// basic set, decided at dispatch, as for every workflow script step. A step without
// one queues unpinned (an inline script, which never gets a relay).
// StartExecution is called per device so each queue entry has a unique ExecutionID
// (the queue store uses ExecutionID as the map key).
func (n *ScriptNode) executeQueued(ctx context.Context, input workflow.NodeInput, devices []fleet.StewardResult) (workflow.NodeOutput, error) {
	queueMeta, err := n.queueMetadata(input)
	if err != nil {
		return workflow.NodeOutput{Success: false, Error: err.Error()}, err
	}
	vs, err := n.readQueuedScript()
	if err != nil {
		return refuseStep(err)
	}
	// Every device's parameters resolve before anything starts or queues, so a
	// required parameter with no value refuses the step with nothing queued.
	params, err := n.resolveDeviceParams(ctx, vs, devices)
	if err != nil {
		return refuseStep(err)
	}

	var firstExecutionID string
	for _, device := range devices {
		deviceID := device.ID
		// Per-device execution so each queue entry gets a unique ExecutionID.
		execution, err := n.monitor.StartExecution(ctx, n.config.ScriptID, n.Name, "", []string{deviceID})
		if err != nil {
			return workflow.NodeOutput{
				Success: false,
				Error:   fmt.Sprintf("failed to start execution monitoring: %v", err),
			}, err
		}
		if firstExecutionID == "" {
			firstExecutionID = execution.ID
		}

		qe := &script.QueuedExecution{
			ExecutionID:      execution.ID,
			ScriptRef:        n.config.ScriptID,
			ScriptVersion:    n.config.ScriptVersion,
			Shell:            n.config.Shell,
			Parameters:       params[deviceID],
			Timeout:          n.config.Timeout,
			ExecutionContext: n.config.ExecutionContext,
			Metadata:         queueMeta,
		}
		if vs != nil {
			owner, version, approvalHash := n.stepPin(vs)
			qe.WithPinStepScope(owner, version, approvalHash, n.listVersion)
		}
		if err := n.queueStep(deviceID, qe.WithOrigin(n.runOrigin)); err != nil {
			if err == script.ErrDuplicateExecution {
				// Dedup: identical script+device+params already queued.
				// Cancel the orphaned monitor entry to prevent leaks.
				_ = n.monitor.CancelExecution(execution.ID)
				continue
			}
			return workflow.NodeOutput{
				Success: false,
				Error:   fmt.Sprintf("failed to queue execution for device %s: %v", deviceID, err),
			}, err
		}
	}

	return workflow.NodeOutput{
		Success: true,
		Data: recordLibraryPin(map[string]interface{}{
			"execution_id": firstExecutionID,
			"queued":       len(devices),
		}, n.stepPinRecord(vs)),
	}, nil
}

// queueStep queues one execution of this step for deviceID. A workflow script step
// is the only code that queues a library script (Epic #6900: one way in), so it
// alone holds the step capability.
func (n *ScriptNode) queueStep(deviceID string, qe *script.QueuedExecution) error {
	return n.executionQueue.QueueStepExecution(script.NewStepCapability(), deviceID, qe)
}

// resolveDeviceParams resolves the declared parameters of the library script vs
// for each device: the step's literals win, then the
// admin binding, then the parameter's own dna_path (both read from the device's
// DNA attributes), then its default. A step naming no library script carries its
// literals unchanged. A parameter that is required and has no value from any
// source, a failed binding lookup, or a parameter whose value depends on DNA or tags
// of a device that cannot be read (script.ResolveDeviceParams), is an error: the
// caller queues nothing.
// Values are never logged.
func (n *ScriptNode) resolveDeviceParams(ctx context.Context, vs *script.VersionedScript, devices []fleet.StewardResult) (map[string]map[string]string, error) {
	var meta *script.ScriptMetadata
	if vs != nil {
		meta = vs.Metadata
	}
	bindings, err := n.scriptParamBindings(ctx, meta)
	if err != nil {
		return nil, err
	}
	out := make(map[string]map[string]string, len(devices))
	for _, d := range devices {
		resolved, err := script.ResolveDeviceParams(meta, bindings, n.config.Parameters,
			script.DeviceDNA{Attributes: d.DNAAttributes, Unread: d.DNAUnread, TagsUnread: d.TagsUnread})
		if err != nil {
			return nil, fmt.Errorf("device %q: %w; nothing was queued", d.ID, err)
		}
		out[d.ID] = resolved
	}
	return out, nil
}

// scriptParamBindings reads the admin DNA bindings of the step's library script in
// the execution's tenant. A step with no script
// metadata or no lookup has none; a failed lookup is an error, so nothing is queued.
func (n *ScriptNode) scriptParamBindings(ctx context.Context, meta *script.ScriptMetadata) (map[string]string, error) {
	if meta == nil || n.paramBindings == nil {
		return nil, nil
	}
	bindings, err := n.paramBindings(ctx, n.tenantID, n.config.ScriptID)
	if err != nil {
		scriptNodeLogger.Warn("script parameter bindings could not be read",
			"script_id", logging.SanitizeLogValue(n.config.ScriptID), "error", logging.SanitizeLogValue(err.Error()))
		return nil, fmt.Errorf("the parameter bindings of script %q could not be read; nothing was queued", n.config.ScriptID)
	}
	return bindings, nil
}

// pinRecord is what a step's output says about the library object its queued
// commands are pinned to: the version and the library content hash.
type pinRecord struct{ version, hash string }

// recordPinned returns the record for vs when vs is exactly the object the pin
// names (same version, same approval hash under the pinned owner tenant), else
// nil: the output names the pinned object or nothing. The hash recorded is the
// library content hash vs.Hash, never the approval hash.
func recordPinned(vs *script.VersionedScript, owner, version, approvalHash string) *pinRecord {
	if vs == nil || vs.Metadata == nil || vs.Metadata.Version == nil {
		return nil
	}
	if vs.Metadata.Version.String() != version || script.ScriptApprovalHash(owner, vs) != approvalHash {
		return nil
	}
	return &pinRecord{version: version, hash: vs.Hash}
}

// stepPinRecord is the record for a step whose pin comes from stepPin(vs); it
// always matches vs. A nil vs (no library script) records nothing.
func (n *ScriptNode) stepPinRecord(vs *script.VersionedScript) *pinRecord {
	if vs == nil {
		return nil
	}
	owner, version, approvalHash := n.stepPin(vs)
	return recordPinned(vs, owner, version, approvalHash)
}

// recordLibraryPin adds the record's version and hash to the step output data as
// script_version and script_hash. A nil record adds nothing.
func recordLibraryPin(data map[string]interface{}, rec *pinRecord) map[string]interface{} {
	if rec != nil {
		data["script_version"] = rec.version
		data["script_hash"] = rec.hash
	}
	return data
}

// readQueuedScript reads the library script a plain queued step names, in the
// execution's authenticated tenant, before anything is started or queued. A step
// naming no library script returns nil.
func (n *ScriptNode) readQueuedScript() (*script.VersionedScript, error) {
	if n.config.ScriptID == "" {
		return nil, nil
	}
	resolver, ok := n.repository.(script.TenantScriptResolver)
	if !ok {
		return nil, fmt.Errorf("no tenant-resolved script library is configured; a queued script step naming script %q cannot be pinned", n.config.ScriptID)
	}
	if n.tenantID == "" {
		return nil, fmt.Errorf("execution has no authenticated tenant_id; refusing to run a script step")
	}
	return n.readLibraryScript(resolver)
}

// queueMetadata builds the metadata shared by every queue entry of the step; the
// store deep-copies it on enqueue.
func (n *ScriptNode) queueMetadata(input workflow.NodeInput) (map[string]interface{}, error) {
	queueMeta := make(map[string]interface{})
	// The library is stored per tenant: the dispatcher resolves the run's script
	// from the node's authenticated tenant, never from workflow input.
	queueMeta["tenant_id"] = n.tenantID
	if runID, ok := input.Context["workflow_run_id"]; ok {
		queueMeta["workflow_run_id"] = runID
	}
	if wfName, ok := input.Context["workflow_name"]; ok {
		queueMeta["workflow_name"] = wfName
	}
	if len(n.config.SecretBindings) > 0 {
		bindingsJSON, err := json.Marshal(n.config.SecretBindings)
		if err != nil {
			return nil, fmt.Errorf("failed to encode secret bindings: %w", err)
		}
		queueMeta["secret_bindings"] = string(bindingsJSON)
	}
	return queueMeta, nil
}

// SetParamBindingLookup sets how the node reads the admin DNA bindings of a
// library script's parameters. Without one a step resolves parameters with no
// admin bindings.
func (n *ScriptNode) SetParamBindingLookup(l ParamBindingLookup) {
	n.paramBindings = l
}

// SetFleetQuery sets the fleet query implementation used to resolve and
// tenant-verify device IDs at execution time. Required for both the explicit
// Devices list and DeviceFilter — resolution fails closed without it.
func (n *ScriptNode) SetFleetQuery(q fleet.FleetQuery) {
	n.fleetQuery = q
}

// SetExecutionQueue sets the durable execution queue every script step runs
// through; a node without one refuses to run.
func (n *ScriptNode) SetExecutionQueue(q *script.ExecutionQueue) {
	n.executionQueue = q
	// Wire tracker into queue if already set so queue-path completions are tracked.
	if n.executionTracker != nil && q != nil {
		q.SetExecutionTracker(n.executionTracker)
	}
}

// SetExecutionTracker sets the durable execution tracker. When set, Execute
// writes one ExecutionRecord per device when it reaches a terminal state.
// For the queue path, the tracker is also threaded into the ExecutionQueue so
// that AcknowledgeCompletion writes the record on steward callback.
func (n *ScriptNode) SetExecutionTracker(t script.ExecutionTracker) {
	n.executionTracker = t
	if n.executionQueue != nil {
		n.executionQueue.SetExecutionTracker(t)
	}
}

// defaultRestrictedResultWait is how long a restricted script step waits for its
// queued results, on top of the script's own timeout, before it fails. Entries
// still queued then are cancelled, so nothing runs after the step has failed.
const defaultRestrictedResultWait = 15 * time.Minute

// restrictedResultPoll is how often a restricted step reads the execution monitor.
const restrictedResultPoll = 100 * time.Millisecond

// restrictedStepKeys are the only step.Config keys a restricted script step
// accepts. Everything else is refused, so a key that selects an inline, path or
// command form (or one added later) never reaches the queue by being ignored.
var restrictedStepKeys = map[string]bool{
	"script_id": true, "script_version": true, "parameters": true,
	"devices": true, "device_filter": true, "timeout": true,
	"shell": true, "execution_context": true, "capture_output": true,
	// A script's built-in one-step workflow reads its targets and parameter values
	// from the run's inputs (workflow.BuildScriptRunWorkflow) and pins the approval hash
	// of its script version. The run-input keys are accepted only in that workflow
	// (checkRestrictedRunInputForm); see bindRestrictedRunInputs and checkPinnedApproval.
	workflow.StepConfigTargetInput: true, workflow.StepConfigParameterInputs: true,
	workflow.StepConfigScriptApprovalHash: true,
}

// restrictedRefusedKeys name the forms a restricted step refuses, for a precise
// error. A key in neither map is refused as unsupported.
var restrictedRefusedKeys = map[string]string{
	"inline_script": "an inline script", "secret_bindings": "secret bindings",
	"script": "an inline script", "content": "an inline script",
	"script_path": "a script path", "path": "a script path", "file": "a script path",
	"script_file": "a script path", "command": "a command", "cmd": "a command",
	"args": "a command", "argument_list": "a command",
}

// validateRestrictedStepConfig refuses a raw step.Config a restricted script step
// must not run: any key outside restrictedStepKeys, and any parameter value that
// is not a scalar. It runs on the raw map, before parseScriptStepConfig drops
// keys it does not know.
func validateRestrictedStepConfig(raw map[string]interface{}) error {
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if restrictedStepKeys[k] {
			continue
		}
		if what, ok := restrictedRefusedKeys[k]; ok {
			return fmt.Errorf("a restricted script step does not allow %s (%q)", what, k)
		}
		return fmt.Errorf("a restricted script step does not allow the key %q", k)
	}
	params, present := raw["parameters"]
	if !present || params == nil {
		return nil
	}
	m, ok := params.(map[string]interface{})
	if !ok {
		return fmt.Errorf("a restricted script step needs parameters as a mapping of names to literal values")
	}
	for name, v := range m {
		switch v.(type) {
		case string, bool, int, int32, int64, uint, uint32, uint64, float32, float64:
		default:
			return fmt.Errorf("parameter %q must be a literal value", name)
		}
	}
	return nil
}

// isLiteralParamValue reports whether v carries no template or variable-reference
// marker. A restricted step passes only literal values: an expression would be
// evaluated by something other than the approved script's declared schema.
func isLiteralParamValue(v string) bool {
	return !strings.Contains(v, "{{") && !strings.Contains(v, "${")
}

// restrictedRun is one queued command of a restricted step.
type restrictedRun struct{ deviceID, executionID string }

func refuseStep(err error) (workflow.NodeOutput, error) {
	return workflow.NodeOutput{Success: false, Error: err.Error()}, err
}

// executeRestricted runs the script step of a restricted automation execution.
// Order matters: the cheap structural refusals first, then the approver, then the
// parameters against the approved version's schema, then the devices, and only
// then the queue. Every refusal happens with nothing queued.
func (n *ScriptNode) executeRestricted(ctx context.Context, input workflow.NodeInput) (workflow.NodeOutput, error) {
	vs, decision, err := n.authorizeRestricted(ctx)
	if err != nil {
		return refuseStep(err)
	}
	step, devices, err := n.bindRestrictedRunInputs(ctx, vs)
	if err != nil {
		return refuseStep(err)
	}
	if err := step.checkRestrictedScript(vs); err != nil {
		return refuseStep(err)
	}
	if devices == nil {
		devices, err = step.resolveRestrictedDevices(ctx)
	}
	if err != nil {
		return refuseStep(fmt.Errorf("failed to resolve device IDs: %w", err))
	}
	if len(devices) == 0 {
		scriptNodeLogger.Warn("fleet filter matched no devices; skipping script dispatch", "node", n.Name)
		return workflow.NodeOutput{
			Success: true,
			Data:    map[string]interface{}{"warning": "fleet filter matched no devices"},
		}, nil
	}
	runs, deduped, err := step.queueRestricted(ctx, input, vs, decision, devices)
	if err != nil {
		return refuseStep(err)
	}
	return step.awaitRestricted(ctx, recordPinned(vs, decision.OwnerTenant, decision.Version, decision.ApprovalHash), runs, deduped)
}

// bindRestrictedRunInputs binds the targets and parameter values of a restricted run
// step (a script's built-in one-step workflow, run under a grant), read from the
// execution's admitted run-input snapshot and never from input.Data, and returns the
// step to run with them and its devices. The binding is made on a copy of the node
// and its config, so the node itself is never changed and a repeat Execute behaves
// the same. They are then checked like a restricted step's: the devices against the
// run tenant, the values against the approved version's declared schema. A step that
// reads no run inputs returns n itself and nil devices. A run step that also carries
// devices, a filter or parameter values is refused.
func (n *ScriptNode) bindRestrictedRunInputs(ctx context.Context, vs *script.VersionedScript) (*ScriptNode, []fleet.StewardResult, error) {
	c := n.config
	if !c.readsRunInputs() {
		return n, nil, nil
	}
	if c.TargetInput == "" || len(c.Devices) > 0 || c.DeviceFilter != nil || len(c.Parameters) > 0 {
		return nil, nil, fmt.Errorf("a restricted script step that reads run inputs needs a target_input and takes its targets and parameter values only from the run inputs")
	}
	bound := *c
	step := *n
	step.config = &bound
	params, err := step.runStepParams(vs, step.runInputs)
	if err != nil {
		return nil, nil, err
	}
	devices, _, err := step.runStepTargets(ctx, step.runInputs)
	if err != nil {
		return nil, nil, err
	}
	bound.Parameters = params
	return &step, devices, nil
}

// checkRestrictedConfig refuses what a restricted step may not carry and what it
// cannot run without. Each refusal fails closed.
func (n *ScriptNode) checkRestrictedConfig() error {
	if err := n.checkRestrictedForms(); err != nil {
		return err
	}
	return n.checkRestrictedWiring()
}

// checkRestrictedForms refuses the forms a grant must not reach: no script id, no
// pinned version, an inline script, secret bindings.
func (n *ScriptNode) checkRestrictedForms() error {
	c := n.config
	switch {
	case c.ScriptID == "":
		return fmt.Errorf("a restricted script step needs a script_id")
	case c.ScriptVersion == "":
		return fmt.Errorf("a restricted script step needs an explicit script_version; it never runs the latest")
	case c.InlineScript != "":
		return fmt.Errorf("a restricted script step does not allow an inline script")
	case len(c.SecretBindings) > 0:
		return fmt.Errorf("a restricted script step does not allow secret bindings")
	}
	return n.checkRestrictedRunInputForm()
}

// checkRestrictedRunInputForm refuses a restricted step that reads run inputs anywhere
// but in the built-in one-step workflow of its own script (workflow.ScriptRunWorkflowName,
// a name no stored workflow can have), so a stored workflow run under a grant never lets
// the grant's caller choose its targets and parameter values; and one that does not pin
// the approval hash of its script version, which checkPinnedApproval then requires.
func (n *ScriptNode) checkRestrictedRunInputForm() error {
	c := n.config
	switch {
	case !c.readsRunInputs():
		return nil
	case n.origin.workflowName != workflow.ScriptRunWorkflowName(c.ScriptID):
		return fmt.Errorf("a restricted script step reads run inputs only in the built-in workflow of its script; nothing was queued")
	case c.ScriptApprovalHash == "":
		return fmt.Errorf("a restricted script step that reads run inputs needs the %s of its script version; nothing was queued", workflow.StepConfigScriptApprovalHash)
	}
	return nil
}

// checkRestrictedWiring refuses a restricted step that lacks what it cannot run
// without: the run's ids, an approver, the queue and a tenant-resolved library.
func (n *ScriptNode) checkRestrictedWiring() error {
	switch {
	case n.restricted.RunID == "" || n.restricted.GrantID == "":
		return fmt.Errorf("a restricted script step needs the run id and grant id of its run")
	case n.approver == nil:
		return fmt.Errorf("no script approver is configured; a restricted script step cannot run")
	case n.executionQueue == nil || n.monitor == nil:
		return fmt.Errorf("no execution queue is configured; a restricted script step runs only through the queue")
	}
	if _, ok := n.repository.(script.TenantScriptResolver); !ok {
		return fmt.Errorf("no tenant-resolved script library is configured; a restricted script step cannot run")
	}
	return nil
}

// authorizeRestricted asks the approver about the pinned script and returns the
// approved version with the decision whose pin the queue binds the command to.
// Pending and denied decisions, an approver error and an incomplete decision all
// fail the step; a pending decision is first handed to the pending recorder.
func (n *ScriptNode) authorizeRestricted(ctx context.Context) (*script.VersionedScript, workflow.ScriptApprovalDecision, error) {
	var d workflow.ScriptApprovalDecision
	if err := n.checkRestrictedConfig(); err != nil {
		return nil, d, err
	}
	id, version := n.config.ScriptID, n.config.ScriptVersion
	d, err := n.approver.Approve(ctx, n.tenantID, n.restricted.Ceiling, id, version)
	if err != nil {
		scriptNodeLogger.Warn("script approval could not be decided",
			"script_id", logging.SanitizeLogValue(id), "error", logging.SanitizeLogValue(err.Error()))
		return nil, d, fmt.Errorf("script %q version %q could not be approved; nothing was queued", id, version)
	}
	if err := n.checkDecision(ctx, d); err != nil {
		return nil, d, err
	}
	if err := n.checkPinnedApproval(d); err != nil {
		return nil, d, err
	}
	vs, err := n.readApproved(d)
	return vs, d, err
}

// checkPinnedApproval refuses an approved decision for other content than the step
// pins. The approver resolves (id, version) nearest library first in the run tenant's
// chain, so a nearer library holding the same id and version would otherwise run its
// own content under the grant. A step that pins an approval hash (the built-in
// workflow of a script always does) runs only a decision with exactly that hash,
// compared in constant time; a step that pins none was refused earlier if it reads
// run inputs.
func (n *ScriptNode) checkPinnedApproval(d workflow.ScriptApprovalDecision) error {
	pinned := n.config.ScriptApprovalHash
	if pinned == "" {
		return nil
	}
	if subtle.ConstantTimeCompare([]byte(pinned), []byte(d.ApprovalHash)) != 1 {
		scriptNodeLogger.Warn("restricted script step refused: the approved content is not the pinned content",
			"script_id", logging.SanitizeLogValue(n.config.ScriptID))
		return fmt.Errorf("script %q version %q: the approved content differs from the content this workflow pins; nothing was queued",
			n.config.ScriptID, n.config.ScriptVersion)
	}
	return nil
}

// checkDecision accepts only an approved, complete decision. A pending one is
// handed to the pending recorder first.
func (n *ScriptNode) checkDecision(ctx context.Context, d workflow.ScriptApprovalDecision) error {
	id, version := n.config.ScriptID, n.config.ScriptVersion
	switch d.State {
	case workflow.ScriptApprovalApproved:
	case workflow.ScriptApprovalPending:
		n.recordPending(ctx, d)
		return fmt.Errorf("script %q version %q is pending approval; nothing was queued%s", id, version, decisionReasonSuffix(d))
	default:
		return fmt.Errorf("script %q version %q is not approved; nothing was queued%s", id, version, decisionReasonSuffix(d))
	}
	if d.OwnerTenant == "" || d.Version == "" || d.ApprovalHash == "" {
		return fmt.Errorf("the script approver returned an incomplete decision for %q; nothing was queued", id)
	}
	return nil
}

// decisionReasonSuffix is ": <reason>" for a decision that states one, so the run's
// error names why the script did not run, and "" otherwise. Only a safe, actionable
// reason is shown as it is (workflow.CallerApprovalReason: the header line to add, or
// that no approval exists for this exact content); any other is the generic
// workflow.ApprovalReasonNotApproved, and the reason itself is logged, sanitized.
func decisionReasonSuffix(d workflow.ScriptApprovalDecision) string {
	if d.Reason == "" {
		return ""
	}
	shown := workflow.CallerApprovalReason(d.Reason)
	if shown != d.Reason {
		scriptNodeLogger.Info("restricted script step not approved", "reason", logging.SanitizeLogValue(d.Reason))
	}
	return ": " + shown
}

// readApproved reads the approved version from the decision's owner tenant, to
// check the step's parameters against its declared schema.
func (n *ScriptNode) readApproved(d workflow.ScriptApprovalDecision) (*script.VersionedScript, error) {
	vs, err := n.repository.(script.TenantScriptResolver).GetForTenant(d.OwnerTenant, n.config.ScriptID, d.Version)
	if err != nil || vs == nil || vs.Metadata == nil {
		return nil, fmt.Errorf("approved script %q version %q could not be read; nothing was queued", n.config.ScriptID, d.Version)
	}
	return vs, nil
}

// recordPending hands a pending decision to the approver's recorder, if it has
// one. A failure is logged only: the step has already failed either way.
func (n *ScriptNode) recordPending(ctx context.Context, d workflow.ScriptApprovalDecision) {
	rec, ok := n.approver.(workflow.ScriptPendingRecorder)
	if !ok {
		return
	}
	if err := rec.RecordPending(ctx, n.tenantID, d); err != nil {
		scriptNodeLogger.Warn("pending script approval could not be recorded",
			"script_id", logging.SanitizeLogValue(n.config.ScriptID), "error", logging.SanitizeLogValue(err.Error()))
	}
}

// checkRestrictedScript checks the step's shell and parameters against the
// approved version's declared schema: every parameter name must be declared, a
// value must be a literal, and a value must be one of the declared AllowedValues.
func (n *ScriptNode) checkRestrictedScript(vs *script.VersionedScript) error {
	if sh := n.config.Shell; sh != "" && sh != vs.Metadata.Shell {
		return fmt.Errorf("shell %q does not match the approved script's shell", sh)
	}
	declared := make(map[string]script.ScriptParameter, len(vs.Metadata.Parameters))
	for _, p := range vs.Metadata.Parameters {
		declared[p.Name] = p
	}
	names := make([]string, 0, len(n.config.Parameters))
	for name := range n.config.Parameters {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p, ok := declared[name]
		if !ok {
			return fmt.Errorf("parameter %q is not declared by the approved script", name)
		}
		value := n.config.Parameters[name]
		if !isLiteralParamValue(value) {
			return fmt.Errorf("parameter %q must be a literal value", name)
		}
		if !p.AllowsValue(value) {
			return fmt.Errorf("the value of parameter %q is not one of its allowed values", name)
		}
	}
	return nil
}

// deviceInRunTenant reports whether a device's own tenant is exactly the run
// tenant: a descendant, ancestor or sibling tenant does not pass. It is the same
// rule as runTenantOnly in features/controller/api, which that package does not
// export.
func deviceInRunTenant(runTenant, deviceTenantID string) bool {
	return runTenant != "" && deviceTenantID == runTenant
}

// resolveRestrictedDevices resolves the step's targets through the fleet query
// and verifies every returned device against the run tenant. A device outside it,
// a filter that names a tenant subtree, or an explicit device that is not one of the
// run tenant's reachable devices (searchDevices) refuses the whole step; no named
// device is silently dropped.
func (n *ScriptNode) resolveRestrictedDevices(ctx context.Context) ([]fleet.StewardResult, error) {
	if f := n.config.DeviceFilter; f != nil && (f.TenantSubtree != "" || len(f.TenantSubtreeIDs) > 0) {
		return nil, fmt.Errorf("device_filter selects a tenant subtree; a restricted script step runs only in the run tenant")
	}
	results, err := n.searchDevices(ctx)
	if err != nil {
		return nil, err
	}
	devices := make([]fleet.StewardResult, 0, len(results))
	found := make(map[string]bool, len(results))
	for _, r := range results {
		if !deviceInRunTenant(n.tenantID, r.TenantID) {
			return nil, errors.New("a device that the targets match is not in the run tenant; refusing the whole step")
		}
		if !found[r.ID] {
			found[r.ID] = true
			devices = append(devices, r)
		}
	}
	for _, requested := range n.config.Devices {
		if !found[requested] {
			return nil, fmt.Errorf("device %q is not a device of the run tenant, or is deregistered or revoked; refusing the whole step", requested)
		}
	}
	return devices, nil
}

// restrictedTimeout is the step's timeout, never above the approved script's own.
func (n *ScriptNode) restrictedTimeout(vs *script.VersionedScript) time.Duration {
	t := n.config.Timeout
	if limit := vs.Metadata.Timeout; limit > 0 && (t == 0 || t > limit) {
		return limit
	}
	return t
}

// restrictedQueuedExecution builds the queue entry for one device from the
// approver's decision: the pin is the decision's owner tenant, resolved version
// and approval hash, and the guard is the run's id and grant id. The shell comes
// from the approved script, never from the step. Its relay scope is the step
// scope decided at dispatch (WithPinStepScope over the execution's list version).
func (n *ScriptNode) restrictedQueuedExecution(executionID string, vs *script.VersionedScript, d workflow.ScriptApprovalDecision, meta map[string]interface{}, params map[string]string) *script.QueuedExecution {
	qe := &script.QueuedExecution{
		ExecutionID:      executionID,
		ScriptRef:        n.config.ScriptID,
		ScriptVersion:    d.Version,
		Shell:            vs.Metadata.Shell,
		Parameters:       params,
		Timeout:          n.restrictedTimeout(vs),
		ExecutionContext: n.config.ExecutionContext,
		Metadata:         meta,
	}
	return qe.WithPinStepScope(d.OwnerTenant, d.Version, d.ApprovalHash, n.listVersion).
		WithGuard(n.restricted.RunID, n.restricted.GrantID)
}

// queueRestricted queues one pinned, guarded command per device. A failure
// cancels what this step already queued, so a refused step leaves nothing behind.
// A device whose identical command is already queued is returned in deduped.
func (n *ScriptNode) queueRestricted(ctx context.Context, input workflow.NodeInput, vs *script.VersionedScript, d workflow.ScriptApprovalDecision, devices []fleet.StewardResult) (runs []restrictedRun, deduped []string, err error) {
	params, err := n.resolveDeviceParams(ctx, vs, devices)
	if err != nil {
		return nil, nil, err
	}
	return n.queueCommands(ctx, input, devices, func(deviceID, executionID string, meta map[string]interface{}) *script.QueuedExecution {
		return n.restrictedQueuedExecution(executionID, vs, d, meta, params[deviceID])
	})
}

// queueCommands queues one command per device, built by build from the device's
// execution id and the metadata shared by the step. A failure cancels what this
// step already queued, so a refused step leaves nothing behind. A device whose
// identical command is already queued is returned in deduped.
func (n *ScriptNode) queueCommands(ctx context.Context, input workflow.NodeInput, devices []fleet.StewardResult, build func(deviceID, executionID string, meta map[string]interface{}) *script.QueuedExecution) (runs []restrictedRun, deduped []string, err error) {
	// The library is resolved from the run's tenant, never from workflow input.
	meta := map[string]interface{}{"tenant_id": n.tenantID}
	if runID, ok := input.Context["workflow_run_id"]; ok {
		meta["workflow_run_id"] = runID
	}
	if wfName, ok := input.Context["workflow_name"]; ok {
		meta["workflow_name"] = wfName
	}
	for _, device := range devices {
		deviceID := device.ID
		execution, startErr := n.monitor.StartExecution(ctx, n.config.ScriptID, n.Name, n.tenantID, []string{deviceID})
		if startErr != nil {
			n.cancelRestricted(runs)
			return nil, nil, fmt.Errorf("failed to start execution monitoring: %w", startErr)
		}
		queueErr := n.queueStep(deviceID, build(deviceID, execution.ID, meta).WithOrigin(n.runOrigin))
		if queueErr == script.ErrDuplicateExecution {
			// Identical script+device+params already queued: drop the orphaned
			// monitor entry and do not wait on a run this step does not own.
			_ = n.monitor.CancelExecution(execution.ID) //nolint:errcheck // the entry was just created
			deduped = append(deduped, deviceID)
			continue
		}
		if queueErr != nil {
			_ = n.monitor.CancelExecution(execution.ID) //nolint:errcheck // the entry was just created
			n.cancelRestricted(runs)
			return nil, nil, fmt.Errorf("failed to queue execution for device %s: %w", deviceID, queueErr)
		}
		runs = append(runs, restrictedRun{deviceID: deviceID, executionID: execution.ID})
	}
	return runs, deduped, nil
}

// cancelRestricted cancels the step's commands that have not finished. A command
// the steward already holds cannot be recalled; it stays guarded by the run.
func (n *ScriptNode) cancelRestricted(runs []restrictedRun) {
	for _, r := range runs {
		_ = n.executionQueue.CancelExecution(r.deviceID, r.executionID) //nolint:errcheck // the entry may already be terminal
	}
}

func terminalStatus(s script.ExecutionStatus) bool {
	switch s {
	case script.StatusCompleted, script.StatusFailed, script.StatusTimeout, script.StatusCancelled:
		return true
	}
	return false
}

// collectRestricted reads each queued command's state from the execution monitor.
// done is true when every command is terminal; failed counts those not completed.
func (n *ScriptNode) collectRestricted(runs []restrictedRun) (results map[string]interface{}, done bool, failed int) {
	results = make(map[string]interface{}, len(runs))
	done = true
	for _, r := range runs {
		dev, err := n.monitor.GetDeviceExecution(r.executionID, r.deviceID)
		if err != nil {
			done = false
			continue
		}
		if !terminalStatus(dev.Status) {
			done = false
			continue
		}
		entry := map[string]interface{}{"status": string(dev.Status), "stdout": dev.Stdout, "stderr": dev.Stderr, "execution_id": r.executionID}
		if dev.Result != nil {
			entry["exit_code"] = dev.Result.ExitCode
		}
		if dev.Error != "" {
			entry["error"] = dev.Error
		}
		if dev.Status != script.StatusCompleted {
			failed++
		}
		results[r.deviceID] = entry
	}
	return results, done, failed
}

// awaitRestricted waits for every queued command to reach a terminal state, so
// the step's output carries each device's result for the steps after it. On a
// cancelled context or a timeout it cancels what is still queued and fails.
func (n *ScriptNode) awaitRestricted(ctx context.Context, rec *pinRecord, runs []restrictedRun, deduped []string) (workflow.NodeOutput, error) {
	wait := n.resultWait
	if wait <= 0 {
		wait = defaultRestrictedResultWait + n.config.Timeout
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	ticker := time.NewTicker(restrictedResultPoll)
	defer ticker.Stop()

	for {
		results, done, failed := n.collectRestricted(runs)
		if done {
			return n.restrictedOutput(rec, runs, deduped, results, failed)
		}
		select {
		case <-ctx.Done():
			n.cancelRestricted(runs)
			return refuseStep(fmt.Errorf("script step cancelled while waiting for results: %w", ctx.Err()))
		case <-timer.C:
			n.cancelRestricted(runs)
			return refuseStep(fmt.Errorf("timed out waiting for script results from %d device(s)", len(runs)))
		case <-ticker.C:
		}
	}
}

// restrictedOutput builds the step output. A command that did not complete fails
// the step with an error (the engine records a step as failed only on an error),
// while the per-device results stay in the output.
func (n *ScriptNode) restrictedOutput(rec *pinRecord, runs []restrictedRun, deduped []string, results map[string]interface{}, failed int) (workflow.NodeOutput, error) {
	data := recordLibraryPin(map[string]interface{}{
		"queued":  len(runs),
		"results": results,
	}, rec)
	if len(runs) > 0 {
		data["execution_id"] = runs[0].executionID
	}
	if len(deduped) > 0 {
		data["deduplicated"] = deduped
	}
	if failed > 0 {
		err := fmt.Errorf("script execution failed on %d of %d device(s)", failed, len(runs))
		return workflow.NodeOutput{Success: false, Data: data, Error: err.Error()}, err
	}
	return workflow.NodeOutput{Success: true, Data: data}, nil
}

// executePublished runs the script step of an execution whose workflow version a
// human published. The publisher's tap covers the step through the Publication's
// script binding: the step runs only the library version (id, version and
// approval hash) the publisher signed, so there is no per-step presence check and
// no approval evaluation (that is the grant path). The step still fails closed: it
// takes only the queue path, runs only the library script pinned by id and version
// in the library of the tenant that owns the published version (the execution's
// authenticated tenant for its own workflow), carries no secret bindings and selects
// devices only through the fleet query inside the execution's tenant: a filter or
// device naming another tenant refuses the whole step.
// Every refusal happens with nothing queued. The step queues its commands and does
// not wait for their results, as an unrestricted queued step never did.
func (n *ScriptNode) executePublished(ctx context.Context, input workflow.NodeInput) (workflow.NodeOutput, error) {
	if err := n.checkPublishedConfig(); err != nil {
		return refuseStep(err)
	}
	vs, err := n.readPublishedScript()
	if err != nil {
		return refuseStep(err)
	}
	devices, err := n.resolveRestrictedDevices(ctx)
	if err != nil {
		return refuseStep(fmt.Errorf("failed to resolve device IDs: %w", err))
	}
	if len(devices) == 0 {
		scriptNodeLogger.Warn("fleet filter matched no devices; skipping script dispatch", "node", n.Name)
		return workflow.NodeOutput{
			Success: true,
			Data:    map[string]interface{}{"warning": "fleet filter matched no devices"},
		}, nil
	}
	params, err := n.resolveDeviceParams(ctx, vs, devices)
	if err != nil {
		return refuseStep(err)
	}
	runs, deduped, err := n.queueCommands(ctx, input, devices, func(deviceID, executionID string, meta map[string]interface{}) *script.QueuedExecution {
		return n.publishedQueuedExecution(executionID, vs, meta, params[deviceID])
	})
	if err != nil {
		return refuseStep(err)
	}
	data := recordLibraryPin(map[string]interface{}{"queued": len(runs)}, n.stepPinRecord(vs))
	if len(runs) > 0 {
		data["execution_id"] = runs[0].executionID
	}
	if len(deduped) > 0 {
		data["deduplicated"] = deduped
	}
	return workflow.NodeOutput{Success: true, Data: data}, nil
}

// checkPublishedConfig refuses what a published step may not carry and what it
// cannot run without: no script id, no pinned version (it never runs the latest),
// an inline script, secret bindings, no authenticated tenant, and a missing queue
// or tenant-resolved library. Devices are checked separately, through the fleet
// query scoped to the tenant (resolveRestrictedDevices).
func (n *ScriptNode) checkPublishedConfig() error {
	c := n.config
	switch {
	case c.ScriptID == "":
		return fmt.Errorf("a script step of a published workflow needs a script_id")
	case c.ScriptVersion == "":
		return fmt.Errorf("a script step of a published workflow needs an explicit script_version; it never runs the latest")
	case c.InlineScript != "":
		return fmt.Errorf("a script step of a published workflow does not allow an inline script")
	case len(c.SecretBindings) > 0:
		return fmt.Errorf("a script step of a published workflow does not allow secret bindings")
	case n.tenantID == "":
		return fmt.Errorf("execution has no authenticated tenant_id; refusing to run a script step")
	case n.executionQueue == nil || n.monitor == nil:
		return fmt.Errorf("no execution queue is configured; a script step of a published workflow runs only through the queue")
	}
	if _, ok := n.repository.(script.TenantScriptResolver); !ok {
		return fmt.Errorf("no tenant-resolved script library is configured; a script step of a published workflow cannot run")
	}
	return nil
}

// libraryTenantID is the tenant whose library the step's script is read and pinned
// from: the owner tenant of a published version (SetPublishedFrom), else the
// execution's authenticated tenant.
func (n *ScriptNode) libraryTenantID() string {
	if n.libraryTenant != "" {
		return n.libraryTenant
	}
	return n.tenantID
}

// readLibraryScript reads the step's script from the library of libraryTenantID,
// never from a tenant named in the step. An empty version reads the latest at this
// moment.
func (n *ScriptNode) readLibraryScript(resolver script.TenantScriptResolver) (*script.VersionedScript, error) {
	vs, err := resolver.GetForTenant(n.libraryTenantID(), n.config.ScriptID, n.config.ScriptVersion)
	if err != nil || vs == nil || vs.Metadata == nil || vs.Metadata.Version == nil {
		return nil, fmt.Errorf("script %q version %q could not be read from the tenant's library; nothing was queued", n.config.ScriptID, n.config.ScriptVersion)
	}
	return vs, nil
}

// readPublishedScript reads the step's library version and refuses it unless the
// verified Publication binds it (checkPublishedBinding).
func (n *ScriptNode) readPublishedScript() (*script.VersionedScript, error) {
	vs, err := n.readLibraryScript(n.repository.(script.TenantScriptResolver))
	if err != nil {
		return nil, err
	}
	if err := n.checkPublishedBinding(vs); err != nil {
		return nil, err
	}
	return vs, nil
}

// checkPublishedBinding refuses a library version the Publication does not bind: the
// workflow version's publication binds no hash for this script id and version (a
// version published before bindings, or one that never referenced it), or the
// library version read now hashes differently from the bound one (it was changed
// after publication). The hash is the one the pin uses, over the same owner tenant.
func (n *ScriptNode) checkPublishedBinding(vs *script.VersionedScript) error {
	b, ok := workflow.FindScriptBinding(n.publishedScripts, n.config.ScriptID, n.config.ScriptVersion)
	if !ok {
		return fmt.Errorf("the workflow version's publication does not bind script %q version %q; the workflow version must be published again; nothing was queued",
			n.config.ScriptID, n.config.ScriptVersion)
	}
	hash := script.ScriptApprovalHash(n.libraryTenantID(), vs)
	if hash == "" || hash != b.ApprovalHash {
		return fmt.Errorf("script %q version %q in the library changed since the workflow version was published; the workflow version must be published again; nothing was queued",
			n.config.ScriptID, n.config.ScriptVersion)
	}
	return nil
}

// publishedQueuedExecution builds the queue entry for one device. The queue keeps no
// version on an entry, so the step's pin is bound as a pin on the library version
// just read: at dispatch the queue reads exactly that version from the pinned
// owner tenant's library and refuses when its content hash differs, so a version edited after this
// step queued never runs. The shell comes from the library script, never from the
// step. The pin carries no guard: the Publication, not a grant, covers this run.
// Its relay scope is decided at every dispatch from the pinned script version's
// list and the execution's list version (WithPinStepScope): (script list ∩
// workflow list) ∪ the script basic set.
func (n *ScriptNode) publishedQueuedExecution(executionID string, vs *script.VersionedScript, meta map[string]interface{}, params map[string]string) *script.QueuedExecution {
	qe := &script.QueuedExecution{
		ExecutionID:      executionID,
		ScriptRef:        n.config.ScriptID,
		ScriptVersion:    n.config.ScriptVersion,
		Shell:            vs.Metadata.Shell,
		Parameters:       params,
		Timeout:          n.restrictedTimeout(vs),
		ExecutionContext: n.config.ExecutionContext,
		Metadata:         meta,
	}
	owner, version, approvalHash := n.stepPin(vs)
	return qe.WithPinStepScope(owner, version, approvalHash, n.listVersion)
}

// stepPin returns the pin of the library version vs in libraryTenantID: owner
// tenant, version and approval hash. The queue re-reads exactly that owner's
// version at dispatch, while the command goes to a device of the execution's tenant.
func (n *ScriptNode) stepPin(vs *script.VersionedScript) (ownerTenant, version, approvalHash string) {
	owner := n.libraryTenantID()
	return owner, vs.Metadata.Version.String(), script.ScriptApprovalHash(owner, vs)
}

// SetPublished marks the node as the script step of an execution whose workflow
// version a human published. The engine sets it through the step executor, from
// the execution and never from step.Config.
func (n *ScriptNode) SetPublished() {
	n.published = true
}

// SetPublishedFrom is SetPublished for a version owned by libraryTenant: the step
// reads, pins and dispatches its script from that tenant's library, and still
// selects devices in the execution's tenant. scripts are the library versions the
// verified Publication binds. The engine sets both from the execution
// (WorkflowExecution.DefinitionTenant and PublishedScripts), never from
// step.Config.
func (n *ScriptNode) SetPublishedFrom(libraryTenant string, scripts []workflow.ScriptBinding) {
	n.SetPublished()
	n.libraryTenant = libraryTenant
	n.publishedScripts = scripts
}

// SetWorkflowListVersion names the stored workflow version whose permission list
// governs the execution (nil: none). The engine sets it through the step executor,
// from the execution and never from step.Config.
func (n *ScriptNode) SetWorkflowListVersion(v *workflow.ListVersion) {
	if v == nil {
		n.listVersion = nil
		return
	}
	n.listVersion = &script.ContentScopeWorkflow{OwnerTenant: v.Owner, ID: v.Name, Version: v.Version, ContentHash: v.ContentHash}
}

// SetRestricted marks the node as the script step of a restricted automation
// execution bound to run. The engine sets it through the step executor, from the
// execution and never from step.Config.
func (n *ScriptNode) SetRestricted(run workflow.RestrictedRun) {
	n.restricted = &run
}

// SetApprover sets the approver a restricted node asks before queueing. A
// restricted node without one refuses to run.
func (n *ScriptNode) SetApprover(a workflow.ScriptApprover) {
	n.approver = a
}

// SetResultWaitTimeout overrides how long a restricted node waits for the queued
// results; zero keeps defaultRestrictedResultWait plus the script's own timeout.
func (n *ScriptNode) SetResultWaitTimeout(d time.Duration) {
	n.resultWait = d
}

// ScriptStepExecutor executes script workflow steps
type ScriptStepExecutor struct {
	runs              *controllerrun.Manager
	paramBindings     ParamBindingLookup
	operatorManifests OperatorManifestLookup
	repository        script.ScriptRepository
	monitor           *script.ExecutionMonitor
	fleetQuery        fleet.FleetQuery
	executionQueue    *script.ExecutionQueue
	executionTracker  script.ExecutionTracker
	approver          workflow.ScriptApprover
	resultWait        time.Duration
}

// NewScriptStepExecutor creates a new script step executor
func NewScriptStepExecutor(repository script.ScriptRepository, monitor *script.ExecutionMonitor) *ScriptStepExecutor {
	return &ScriptStepExecutor{
		repository: repository,
		monitor:    monitor,
	}
}

// ExecuteStep implements workflow.StepExecutor interface. execution.TenantID —
// the engine-injected authenticated tenant, never execution.Variables or
// step.Config — is the only source of tenant scoping passed to the node
// (Issue #4338). It is routed through requireAuthorizedTenant, so an execution
// with no authenticated tenant fails the step closed here rather than reaching
// the fleet with an unscoped (all-tenant) query — the same guard the
// set_ha_role, config_scope_move and ring_health executors use.
func (e *ScriptStepExecutor) ExecuteStep(ctx context.Context, step workflow.Step, execution *workflow.WorkflowExecution) (workflow.StepResult, error) {
	// Refuse the raw config before parseScriptStepConfig drops the keys it does not
	// know: the API key keys on every step, and every form but the literal library
	// form in a restricted execution.
	if err := checkScriptStepConfig(step, execution); err != nil {
		return workflow.StepResult{
			Status:    workflow.StatusFailed,
			StartTime: time.Now(),
			Error:     err.Error(),
		}, err
	}

	// Parse script config from step config
	config, err := parseScriptStepConfig(step.Config)
	if err != nil {
		return workflow.StepResult{
			Status:    workflow.StatusFailed,
			StartTime: time.Now(),
			Error:     fmt.Sprintf("failed to parse script step config: %v", err),
		}, err
	}

	// A device_filter may name a tenant; it must be the authenticated one.
	var configuredTenantID string
	if config.DeviceFilter != nil {
		configuredTenantID = config.DeviceFilter.TenantID
	}
	tenantID, err := requireAuthorizedTenant(execution, configuredTenantID)
	if err != nil {
		err = fmt.Errorf("script step %q: %w", step.Name, err)
		return workflow.StepResult{
			Status:    workflow.StatusFailed,
			StartTime: time.Now(),
			Error:     err.Error(),
		}, err
	}

	// Create script node
	node := NewScriptNode(step.Name, step.Name, config, e.repository, e.monitor)
	node.SetParamBindingLookup(e.paramBindings)
	node.operatorManifests = e.operatorManifests
	node.SetFleetQuery(e.fleetQuery)
	node.SetTenantID(tenantID)
	node.SetExecutionQueue(e.executionQueue)
	node.SetExecutionTracker(e.executionTracker)
	e.configureRestricted(node, execution)

	variables := execution.GetVariables()

	// Propagate workflow context so queue metadata includes workflow_run_id/workflow_name.
	inputCtx := make(map[string]interface{})
	if runID, ok := variables["workflow_run_id"]; ok {
		inputCtx["workflow_run_id"] = runID
	}
	if wfName, ok := variables["workflow_name"]; ok {
		inputCtx["workflow_name"] = wfName
	}

	// Execute node
	startTime := time.Now()
	output, err := node.Execute(ctx, workflow.NodeInput{
		Data:    variables,
		Context: inputCtx,
	})
	endTime := time.Now()

	publishRestrictedResult(step, execution, output)

	// Build step result
	status := workflow.StatusCompleted
	if !output.Success {
		status = workflow.StatusFailed
	}

	return workflow.StepResult{
		Status:    status,
		StartTime: startTime,
		EndTime:   &endTime,
		Duration:  endTime.Sub(startTime),
		Output:    output.Data,
		Error:     output.Error,
	}, err
}

// SetParamBindingLookup sets the admin parameter-binding lookup propagated to
// created script nodes.
func (e *ScriptStepExecutor) SetParamBindingLookup(l ParamBindingLookup) {
	e.paramBindings = l
}

// SetOperatorManifestLookup sets how a run step builds the WebAuthn roster
// manifest each target steward verifies a person's WebAuthn run signature against.
func (e *ScriptStepExecutor) SetOperatorManifestLookup(l OperatorManifestLookup) {
	e.operatorManifests = l
}

// SetRunManager sets the run manager a run step records its run in; without one a
// run step refuses to run.
func (e *ScriptStepExecutor) SetRunManager(m *controllerrun.Manager) {
	e.runs = m
}

// SetFleetQuery sets the fleet query implementation propagated to created script nodes.
func (e *ScriptStepExecutor) SetFleetQuery(q fleet.FleetQuery) {
	e.fleetQuery = q
}

// SetExecutionQueue sets the durable execution queue propagated to created script nodes.
func (e *ScriptStepExecutor) SetExecutionQueue(q *script.ExecutionQueue) {
	e.executionQueue = q
}

// checkScriptStepConfig refuses a raw step config before anything is parsed,
// started or queued: the API key fields for every kind of script step
// (unrestricted, restricted and published, workflow.CheckScriptStepAPIKey), then
// the forms a restricted execution does not accept.
func checkScriptStepConfig(step workflow.Step, execution *workflow.WorkflowExecution) error {
	if err := workflow.CheckScriptStepAPIKey(step.Config); err != nil {
		return err
	}
	return checkRestrictedStep(step, execution)
}

// checkRestrictedStep validates the raw step config of a restricted execution; it
// accepts any step of an unrestricted one.
func checkRestrictedStep(step workflow.Step, execution *workflow.WorkflowExecution) error {
	if execution.Restricted == nil {
		return nil
	}
	if err := validateRestrictedStepConfig(step.Config); err != nil {
		return fmt.Errorf("script step %q: %w", step.Name, err)
	}
	return nil
}

// configureRestricted marks the node of a restricted execution and gives it the
// approver, or marks the node of a publication-verified execution as published.
// Both, and the version whose list bounds the step's relay scope, come from the
// execution, never from step.Config.
func (e *ScriptStepExecutor) configureRestricted(node *ScriptNode, execution *workflow.WorkflowExecution) {
	node.SetWorkflowListVersion(execution.PermissionListVersion())
	node.runOrigin, _ = execution.Record.RunOrigin()
	node.runs, node.origin, node.runInputs = e.runs, runStepOriginOf(execution), execution.RunInputs
	if execution.Restricted == nil {
		if execution.PublicationVerified {
			node.SetPublishedFrom(execution.DefinitionTenant(), execution.PublishedScripts)
		}
		return
	}
	node.SetRestricted(*execution.Restricted)
	node.SetApprover(e.approver)
	node.SetResultWaitTimeout(e.resultWait)
}

// publishRestrictedResult makes a restricted step's output a variable of the run,
// <step>_result, which the steps after it read. A run step's run id becomes the
// variable run_id, so a client polling the execution finds the run to read and
// cancel through /api/v1/runs/{run_id}; no other step sets it from its output.
func publishRestrictedResult(step workflow.Step, execution *workflow.WorkflowExecution, output workflow.NodeOutput) {
	if execution.Restricted != nil && output.Data != nil {
		execution.SetVariable(step.Name+"_result", output.Data)
	}
	if runID, ok := output.Data["run_id"].(string); ok && isRunStep(step) {
		execution.SetVariable("run_id", runID)
	}
}

// SetApprover sets the approver propagated to the nodes of restricted
// executions. Without one a restricted script step fails closed.
func (e *ScriptStepExecutor) SetApprover(a workflow.ScriptApprover) {
	e.approver = a
}

// SetResultWaitTimeout overrides how long a restricted step waits for queued results.
func (e *ScriptStepExecutor) SetResultWaitTimeout(d time.Duration) {
	e.resultWait = d
}

// SetExecutionTracker sets the durable execution tracker propagated to created
// script nodes so queue-path completions are recorded.
func (e *ScriptStepExecutor) SetExecutionTracker(t script.ExecutionTracker) {
	e.executionTracker = t
}

// parseScriptStepConfig converts a map[string]interface{} to ScriptStepConfig
func parseScriptStepConfig(configMap map[string]interface{}) (*ScriptStepConfig, error) {
	if configMap == nil {
		return &ScriptStepConfig{}, nil
	}

	config := &ScriptStepConfig{}

	// Parse string fields
	if scriptID, ok := configMap["script_id"].(string); ok {
		config.ScriptID = scriptID
	}
	if scriptVersion, ok := configMap["script_version"].(string); ok {
		config.ScriptVersion = scriptVersion
	}
	if inlineScript, ok := configMap["inline_script"].(string); ok {
		config.InlineScript = inlineScript
	}
	if shell, ok := configMap["shell"].(string); ok {
		config.Shell = script.ShellType(shell)
	}
	if ec, ok := configMap["execution_context"].(string); ok {
		config.ExecutionContext = script.ExecutionContext(ec)
	}

	// Parse parameters map
	if params, ok := configMap["parameters"].(map[string]interface{}); ok {
		config.Parameters = make(map[string]string)
		for k, v := range params {
			if strVal, ok := v.(string); ok {
				config.Parameters[k] = strVal
			} else {
				config.Parameters[k] = fmt.Sprintf("%v", v)
			}
		}
	}

	// Parse devices slice
	if devices, ok := configMap["devices"].([]interface{}); ok {
		config.Devices = make([]string, 0, len(devices))
		for _, d := range devices {
			if devStr, ok := d.(string); ok {
				config.Devices = append(config.Devices, devStr)
			}
		}
	}

	// Parse device_filter into fleet.Filter
	if df, ok := configMap["device_filter"].(map[string]interface{}); ok {
		config.DeviceFilter = parseDeviceFilter(df)
	}
	if err := parseRunInputConfig(configMap, config); err != nil {
		return nil, err
	}

	// Parse timeout duration
	if timeout, ok := configMap["timeout"].(string); ok {
		if duration, err := time.ParseDuration(timeout); err == nil {
			config.Timeout = duration
		}
	} else if timeoutInt, ok := configMap["timeout"].(int64); ok {
		config.Timeout = time.Duration(timeoutInt)
	} else if timeoutInt, ok := configMap["timeout"].(int); ok {
		config.Timeout = time.Duration(timeoutInt)
	}

	// Parse boolean fields
	if captureOutput, ok := configMap["capture_output"].(bool); ok {
		config.CaptureOutput = captureOutput
	}
	if waitForCompletion, ok := configMap["wait_for_completion"].(bool); ok {
		config.WaitForCompletion = waitForCompletion
	}

	// Parse secret_bindings slice
	if rawBindings, ok := configMap["secret_bindings"].([]interface{}); ok {
		config.SecretBindings = make([]script.ParamBinding, 0, len(rawBindings))
		for i, rb := range rawBindings {
			bm, ok := rb.(map[string]interface{})
			if !ok {
				return nil, fmt.Errorf("secret_bindings[%d]: expected a mapping, got %T", i, rb)
			}
			var binding script.ParamBinding
			if name, ok := bm["name"].(string); ok {
				binding.Name = name
			}
			if from, ok := bm["from"].(string); ok {
				binding.From = script.ParamSource(from)
			}
			if key, ok := bm["key"].(string); ok {
				binding.Key = key
			}
			if value, ok := bm["value"].(string); ok {
				binding.Value = value
			}
			config.SecretBindings = append(config.SecretBindings, binding)
		}
	}

	return config, nil
}

// parseDeviceFilter converts a step's device_filter mapping to a fleet.Filter. A
// value of the wrong type is ignored, as for every other key of the step config.
func parseDeviceFilter(df map[string]interface{}) *fleet.Filter {
	filter := &fleet.Filter{}
	for key, dst := range map[string]*string{
		"tenant_id": &filter.TenantID, "os": &filter.OS, "platform": &filter.Platform,
		"architecture": &filter.Architecture, "status": &filter.Status, "hostname": &filter.Hostname,
	} {
		if v, ok := df[key].(string); ok {
			*dst = v
		}
	}
	filter.Tags = stringList(df["tags"])
	filter.DNAAttributes = stringMap(df["dna_attributes"])
	return filter
}

// stringList returns the string items of raw when it is a list (non-nil, possibly
// empty), else nil.
func stringList(raw interface{}) []string {
	items, ok := raw.([]interface{})
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// stringMap returns the string values of raw when it is a mapping (non-nil,
// possibly empty), else nil.
func stringMap(raw interface{}) map[string]string {
	m, ok := raw.(map[string]interface{})
	if !ok {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			out[k] = s
		}
	}
	return out
}
