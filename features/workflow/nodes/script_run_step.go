// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package nodes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/features/controller/fleet/selector"
	controllerrun "github.com/cfgis/cfgms/features/controller/run"
	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/features/workflow"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// A run step is the script step of a script's one-step workflow
// (workflow.BuildScriptRunWorkflow): its targets and parameter values are run
// inputs, never content. It starts one script run (RunRecord plus one JobRecord per
// device) through controllerrun.StartScriptStep, so the run's status, per-device
// results and cancel are read and acted on through /api/v1/runs/{id}.

// readsRunInputs reports whether the step is a run step.
func (c *ScriptStepConfig) readsRunInputs() bool {
	return c.TargetInput != "" || len(c.ParameterInputs) > 0
}

// isRunStep reports whether step's raw config makes it a run step.
func isRunStep(step workflow.Step) bool {
	_, target := step.Config[workflow.StepConfigTargetInput]
	_, params := step.Config[workflow.StepConfigParameterInputs]
	return step.Type == workflow.StepTypeScript && (target || params)
}

// parseRunInputConfig reads the keys of the built-in one-step workflow's step config:
// target_input, a string; script_approval_hash, a string; and parameter_inputs, a
// mapping of parameter names to input names.
func parseRunInputConfig(configMap map[string]interface{}, config *ScriptStepConfig) error {
	if err := parseStringKey(configMap, workflow.StepConfigTargetInput, "must name a run input", &config.TargetInput); err != nil {
		return err
	}
	if err := parseStringKey(configMap, workflow.StepConfigScriptApprovalHash, "must be an approval hash", &config.ScriptApprovalHash); err != nil {
		return err
	}
	return parseParameterInputs(configMap, config)
}

// parseStringKey sets dst to the string value of key when configMap holds it; a value
// that is not a string is an error naming key and what it must be.
func parseStringKey(configMap map[string]interface{}, key, must string, dst *string) error {
	v, present := configMap[key]
	if !present {
		return nil
	}
	s, ok := v.(string)
	if !ok {
		return fmt.Errorf("%s %s", key, must)
	}
	*dst = s
	return nil
}

// parseParameterInputs reads parameter_inputs, a mapping of parameter names to input names.
func parseParameterInputs(configMap map[string]interface{}, config *ScriptStepConfig) error {
	raw, present := configMap[workflow.StepConfigParameterInputs]
	if !present || raw == nil {
		return nil
	}
	m, ok := raw.(map[string]interface{})
	if !ok {
		return fmt.Errorf("%s must map parameter names to run inputs", workflow.StepConfigParameterInputs)
	}
	config.ParameterInputs = make(map[string]string, len(m))
	for param, in := range m {
		name, ok := in.(string)
		if !ok || name == "" {
			return fmt.Errorf("%s: parameter %q must name a run input", workflow.StepConfigParameterInputs, param)
		}
		config.ParameterInputs[param] = name
	}
	return nil
}

// runStepOriginOf is the origin of the run steps of execution.
func runStepOriginOf(execution *workflow.WorkflowExecution) runStepOrigin {
	o := runStepOrigin{executionID: execution.ID, workflowName: execution.WorkflowName}
	if execution.Record != nil {
		o.startedBy = execution.Record.StartedBy.ID
		o.startedByKind = execution.Record.StartedBy.Kind
		o.recordVersion = execution.Record.Version
	}
	o.publishedHash, o.publishedVersion = execution.PublishedContentHash, execution.PublishedVersion
	return o
}

// executeRunStep runs a run step: it is admitted like any published step (the
// Publication binds the library version read now), its devices come from the
// targets input inside the run tenant, its parameter values from the parameter
// inputs (literal values of declared parameters only), and its run starts through
// controllerrun.StartScriptStep. The inputs are read only from the execution's
// admitted run-input snapshot (n.runInputs), never from input.Data: a step that ran
// before it can set any variable. Every refusal happens with nothing created or
// queued. The step output names the run (run_id).
func (n *ScriptNode) executeRunStep(ctx context.Context, _ workflow.NodeInput) (workflow.NodeOutput, error) {
	vs, err := n.admitRunStep()
	if err != nil {
		return refuseStep(err)
	}
	devices, filter, err := n.runStepTargets(ctx, n.runInputs)
	if err != nil {
		return refuseStep(err)
	}
	params, err := n.runStepParams(vs, n.runInputs)
	if err != nil {
		return refuseStep(err)
	}
	bindings, err := n.scriptParamBindings(ctx, vs.Metadata)
	if err != nil {
		return refuseStep(err)
	}
	spec := n.runStepSpec(vs, devices, filter, params, bindings)
	spec.PersonRun, spec.PersonRunManifests, err = n.runStepPersonRun(ctx, vs, devices, params, bindings)
	if err != nil {
		return refuseStep(err)
	}
	runID, err := controllerrun.StartScriptStep(ctx, n.runs, n.executionQueue, spec)
	if err != nil {
		return refuseStep(fmt.Errorf("the run of script %q could not be started; nothing was queued: %w", n.config.ScriptID, err))
	}
	data := map[string]interface{}{"run_id": runID, "queued": len(devices)}
	return workflow.NodeOutput{Success: true, Data: recordLibraryPin(data, n.stepPinRecord(vs))}, nil
}

// admitRunStep refuses a run step that is not of a published version, carries
// targets or parameter values as content, or cannot record its run; then reads the
// library version the Publication binds.
func (n *ScriptNode) admitRunStep() (*script.VersionedScript, error) {
	if err := n.checkRunStepConfig(); err != nil {
		return nil, err
	}
	if err := n.checkPublishedConfig(); err != nil {
		return nil, err
	}
	return n.readPublishedScript()
}

func (n *ScriptNode) checkRunStepConfig() error {
	c := n.config
	switch {
	case !n.published:
		return errors.New("a script step that reads run inputs runs only from a published workflow version")
	case c.TargetInput == "":
		return errors.New("a script step that reads run inputs needs a target_input")
	case len(c.Devices) > 0 || c.DeviceFilter != nil || len(c.Parameters) > 0:
		return errors.New("a script step that reads run inputs takes its targets and parameter values only from the run inputs")
	case n.runs == nil:
		return errors.New("no run manager is configured; a script step that reads run inputs cannot record its run")
	}
	return nil
}

// runStepTargets selects the devices of the targets input inside the run tenant
// (resolveRestrictedDevices). A selector that names a tenant, does not parse or
// matches no device of the run tenant refuses the step.
func (n *ScriptNode) runStepTargets(ctx context.Context, vars map[string]interface{}) ([]fleet.StewardResult, fleet.Filter, error) {
	expr, _ := vars[n.config.TargetInput].(string)
	filter, tenantPath, err := selector.Parse(expr)
	switch {
	case !workflow.IsLiteralRunInput(expr):
		return nil, filter, errors.New("the targets input takes a literal device selector only; nothing was queued")
	case err != nil:
		// The selector's error can quote the input, which is a value of the run.
		return nil, filter, errors.New("the targets input is not a device selector; the usual cause is an unknown key, " +
			"or a term that takes one value and is given more than once; nothing was queued")
	case tenantPath != "":
		return nil, filter, errors.New("the targets input selects devices inside the run tenant; it never names a tenant; nothing was queued")
	}
	n.config.DeviceFilter = &filter
	devices, err := n.resolveRestrictedDevices(ctx)
	if err != nil {
		return nil, filter, fmt.Errorf("failed to resolve device IDs: %w", err)
	}
	if len(devices) == 0 {
		return nil, filter, errors.New("the targets matched no device in the run tenant that a script can be sent to; nothing was queued")
	}
	return devices, filter, requireNamedDevices(filter.IDs, devices)
}

// requireNamedDevices refuses a selector that names a device id the run tenant's
// matches do not hold: a device of another tenant, one that does not exist, or a
// deregistered or revoked one is refused, never silently dropped. The error has the
// position of the id in the targets: an id that was not found can be any text of the run.
func requireNamedDevices(ids []string, devices []fleet.StewardResult) error {
	found := make(map[string]bool, len(devices))
	for _, d := range devices {
		found[d.ID] = true
	}
	for i, id := range ids {
		if !found[id] {
			return fmt.Errorf("the targets name a device (%d of %d) that is not a matched device of the run tenant, "+
				"or is deregistered or revoked; nothing was queued", i+1, len(ids))
		}
	}
	return nil
}

// runStepParams returns the literal values of the parameter inputs supplied, each
// for a parameter vs declares. A mapped parameter vs does not declare and a value
// that is not a literal string refuse the step. (A supplied param_<name> no step
// reads is refused at start, CheckRunInputs, and never enters the snapshot.)
func (n *ScriptNode) runStepParams(vs *script.VersionedScript, vars map[string]interface{}) (map[string]string, error) {
	declared := make(map[string]bool, len(vs.Metadata.Parameters))
	for _, p := range vs.Metadata.Parameters {
		declared[p.Name] = true
	}
	params := make(map[string]string, len(n.config.ParameterInputs))
	for param, in := range n.config.ParameterInputs {
		if !declared[param] {
			return nil, fmt.Errorf("script %q version %q declares no parameter %q; nothing was queued", n.config.ScriptID, n.config.ScriptVersion, param)
		}
		raw, present := vars[in]
		if !present || raw == nil {
			continue
		}
		v, ok := raw.(string)
		if !ok || !workflow.IsLiteralRunInput(v) {
			return nil, fmt.Errorf("parameter %q takes a literal value only; nothing was queued", param)
		}
		params[param] = v
	}
	return params, nil
}

// runStepSpec is the script run a run step starts: the pinned library version of
// the published step, the execution's tenant and devices, and the execution as its
// origin, whose list version bounds the relay scope at each dispatch.
func (n *ScriptNode) runStepSpec(vs *script.VersionedScript, devices []fleet.StewardResult, filter fleet.Filter,
	params, bindings map[string]string) controllerrun.ScriptStep {
	owner, version, approvalHash := n.stepPin(vs)
	return controllerrun.ScriptStep{
		Step:    script.NewStepCapability(),
		Devices: devices, TenantID: n.tenantID, CreatedBy: n.origin.startedBy, Filter: filter,
		ScriptRef: n.config.ScriptID, Shell: vs.Metadata.Shell,
		Params: params, ScriptMeta: vs.Metadata, ParamBindings: bindings,
		Pin: controllerrun.ScriptRunPin{OwnerTenant: owner, Version: version, ApprovalHash: approvalHash,
			ContentHash: vs.Hash, RequestedVersion: n.config.ScriptVersion, Origin: n.runOrigin},
		OperatorPrincipal: n.runStepOperatorPrincipal(vs),
		Workflow: &controllerrun.WorkflowOrigin{ExecutionID: n.origin.executionID, Name: n.origin.workflowName,
			ListVersion: n.listVersion},
	}
}

// runStepOperatorPrincipal is the person a run step records on its queue entries as
// the operator principal, which the dispatcher sends as the operator-origin marker
// a locked-down steward accepts. Only a person's run now, started by the caller, of
// the script's own one-step workflow has one: the run record says a person started
// it (a run a script starts through the steward relay carries its parent's origin,
// which may be a person's, but is not that person's run now), the run's origin is a
// person with an account ID, the run is not nested (its record names the version the caller ran,
// so a parent workflow's call of script-run-X never qualifies), the workflow is
// named workflow.ScriptRunWorkflowName(script id), and the executing stored version
// (the version the engine admitted and verified, whether or not a person set a
// permission list on it) is exactly what workflow.BuildScriptRunWorkflow
// builds for the pinned script version, compared by canonical hash. A trigger run
// (a schedule, an event or a trigger's run now), a grant, an API key and every other
// workflow have none. It is read from the run's recorded origin, never from the run
// inputs.
func (n *ScriptNode) runStepOperatorPrincipal(vs *script.VersionedScript) string {
	origin := n.runOrigin
	if n.origin.startedByKind != workflow.RunInitiatorUser || origin.Kind != business.RunOriginPerson || origin.ID == "" ||
		!n.isTopLevelScriptRunWorkflow(vs) {
		return ""
	}
	return origin.ID
}

// isTopLevelScriptRunWorkflow reports whether the run is a caller-started run of
// exactly the stored script-run workflow of the pinned script version.
func (n *ScriptNode) isTopLevelScriptRunWorkflow(vs *script.VersionedScript) bool {
	scriptID := n.config.ScriptID
	switch {
	case scriptID == "" || n.origin.workflowName != workflow.ScriptRunWorkflowName(scriptID),
		n.origin.recordVersion == "", n.origin.publishedHash == "", vs == nil || vs.Metadata == nil:
		return false
	}
	built, err := workflow.BuildScriptRunWorkflow(n.libraryTenantID(), vs)
	if err != nil || vs.Metadata.ID != scriptID {
		return false
	}
	hash, err := workflow.CanonicalWorkflowHash(built)
	return err == nil && n.origin.publishedHash == hash &&
		n.origin.publishedVersion == built.Version && n.origin.recordVersion == built.Version
}

// errPersonRunNotSigned refuses a person's run now whose verified run signature is
// not over the run the step starts. Nothing is queued: an entry of that run without
// the signature would reach a steward that has no person's signature to verify.
var errPersonRunNotSigned = errors.New("the person's run signature is not over this run (the script version, its parameter values, " +
	"the parameters the controller fills or the targets changed since it was signed); sign the run again; nothing was queued")

// runStepPersonRun is the person's run signature a run step records on its queue
// entries (Epic #6900), with each signed device's WebAuthn roster manifest for a
// WebAuthn proof. Only the run that records an operator principal
// (runStepOperatorPrincipal) records one, from its origin. A signature on such a
// run must be over exactly the run the step starts (personRunSignsRun: the script
// id, the SHA-256 of the pinned version's bytes, its interpreter, the signed values
// and controller-filled names script.PersonRunParameters gives for the step's
// literal parameters and the bindings read now) and name every device the step
// queues, and a WebAuthn one needs the manifest lookup; anything else refuses the
// step with nothing queued (errPersonRunNotSigned). A run whose origin carries a
// signature but that is not such a run is refused the same way: the signature is
// never dropped to queue the run unsigned. A run whose origin carries none records
// none.
// DNABound records whether the version declares a DNA-bound parameter (a dna_path
// or an admin binding), which a locked target refuses (locked_run_dna_parameter).
func (n *ScriptNode) runStepPersonRun(ctx context.Context, vs *script.VersionedScript, devices []fleet.StewardResult,
	params, bindings map[string]string) (*script.PersonRunSignature, map[string]string, error) {
	sig := n.runOrigin.RunSignature
	if sig == nil {
		return nil, nil, nil
	}
	if n.runStepOperatorPrincipal(vs) == "" || !personRunSignsRun(sig, vs, params, bindings) || !signsEveryDevice(sig, devices) {
		return nil, nil, errPersonRunNotSigned
	}
	run := &script.PersonRunSignature{RunSignature: *sig, DNABound: script.DeclaresDNABoundParameter(vs.Metadata, bindings)}
	if !sig.IsWebAuthn() {
		return run, nil, nil
	}
	if n.operatorManifests == nil {
		return nil, nil, errors.New("a WebAuthn run signature cannot be carried: no operator manifest lookup is configured; nothing was queued")
	}
	manifests := make(map[string]string, len(devices))
	for _, d := range devices {
		// A device whose manifest cannot be built gets none; its steward cannot
		// verify the proof and refuses the run.
		if m, err := n.operatorManifests(ctx, d.ID); err == nil {
			manifests[d.ID] = m
		}
	}
	return run, manifests, nil
}

// signsEveryDevice reports whether sig's signed targets name every device.
func signsEveryDevice(sig *business.RunSignature, devices []fleet.StewardResult) bool {
	for _, d := range devices {
		if !slices.Contains(sig.Targets, d.ID) {
			return false
		}
	}
	return true
}

// personRunSignsRun reports whether sig is a signature over the run of vs with
// the literal parameter values params and the admin bindings bindings: the signed
// values and the controller-filled names script.PersonRunParameters gives.
func personRunSignsRun(sig *business.RunSignature, vs *script.VersionedScript, params, bindings map[string]string) bool {
	if vs == nil || vs.Metadata == nil {
		return false
	}
	sum := sha256.Sum256([]byte(vs.Content))
	want, controller := script.PersonRunParameters(vs.Metadata, bindings, params)
	signed := sig.Parameters
	if signed == nil {
		signed = map[string]string{}
	}
	return sig.ScriptID == vs.Metadata.ID && sig.Shell == string(vs.Metadata.Shell) &&
		sig.ScriptSHA256 == hex.EncodeToString(sum[:]) &&
		maps.Equal(signed, want) && slices.Equal(sig.ControllerParameters, controller)
}
