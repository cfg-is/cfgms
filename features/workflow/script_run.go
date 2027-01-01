// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

// Run now of a library script is a trigger of a published one-step workflow (Epic
// #6900). The workflow is content: one workflow per library script
// (ScriptRunWorkflowName), one version per script version, whose one script step
// pins that script version. The targets and the parameter values are run inputs,
// never content: the step reads the device selector from the input
// ScriptRunTargetsInput and each parameter's literal value from the input
// ScriptRunParamInputPrefix + the parameter's name.
const (
	// ScriptRunWorkflowPrefix prefixes the name of a script's one-step workflow. It is
	// the operator-payload constant, so a workflow binding (WorkflowBinding) can never
	// name one.
	ScriptRunWorkflowPrefix = operatorpayload.ScriptRunWorkflowPrefix
	// ScriptRunTargetsInput is the run input holding the device selector, which
	// selects devices inside the run tenant only.
	ScriptRunTargetsInput = "targets"
	// ScriptRunParamInputPrefix prefixes the run input of one script parameter.
	ScriptRunParamInputPrefix = "param_"
	// ScriptRunStepName is the name of the one script step.
	ScriptRunStepName = "run"
	// StepConfigTargetInput names the run input a script step reads its device
	// selector from; StepConfigParameterInputs maps a script parameter to the run
	// input holding its literal value.
	StepConfigTargetInput     = "target_input"
	StepConfigParameterInputs = "parameter_inputs"
	// StepConfigScriptApprovalHash carries, in the step of a script's one-step
	// workflow, the approval hash of the script version in the tenant whose library holds
	// it (script.ScriptApprovalHash): the owner tenant, id, version, content hash, shell,
	// timeout and parameters. The canonical content hash of the workflow covers it, so
	// the hash a client reads, a trigger pins and the engine verifies changes when the
	// script content changes or another tenant's library holds the script.
	StepConfigScriptApprovalHash = "script_approval_hash"
)

// ScriptRunWorkflowName is the name of the one-step workflow of library script scriptID.
func ScriptRunWorkflowName(scriptID string) string {
	return ScriptRunWorkflowPrefix + scriptID
}

// IsScriptRunName reports whether name is in the reserved script-run namespace. A stored
// workflow of such a name is never read: the store lookups of this package treat it as
// not held, because the workflow is derived from the script library.
func IsScriptRunName(name string) bool {
	return strings.HasPrefix(name, ScriptRunWorkflowPrefix)
}

// BuildScriptRunWorkflow returns the one-step workflow version that runs exactly the
// library script version vs, held in ownerTenant's library: named
// ScriptRunWorkflowName, versioned as the script version, with one script step pinning
// that version, carrying its approval hash in ownerTenant (StepConfigScriptApprovalHash)
// and reading the run inputs (targets and one param_<name> per declared parameter). It
// is deterministic: the same script version of the same owner always yields the same
// content hash, and other content or another owner another one. A script whose version
// is not one exact version, or whose parameter name cannot name a run input, is
// refused, and so is an empty owner.
func BuildScriptRunWorkflow(ownerTenant string, vs *script.VersionedScript) (*VersionedWorkflow, error) {
	approvalHash, err := scriptRunApprovalHash(ownerTenant, vs)
	if err != nil {
		return nil, err
	}
	version := vs.Metadata.Version.String()
	sv, err := ParseSemanticVersion(version)
	if err != nil || vs.Metadata.Version.BuildMeta != "" {
		return nil, fmt.Errorf("build script run workflow: %q is not one exact version", version)
	}
	inputs, paramInputs, err := scriptRunInputs(vs.Metadata.Parameters)
	if err != nil {
		return nil, err
	}
	config := map[string]interface{}{
		"script_id":                  vs.Metadata.ID,
		"script_version":             version,
		StepConfigTargetInput:        ScriptRunTargetsInput,
		StepConfigScriptApprovalHash: approvalHash,
	}
	if len(paramInputs) > 0 {
		config[StepConfigParameterInputs] = paramInputs
	}
	return &VersionedWorkflow{
		Workflow: Workflow{
			Name:        ScriptRunWorkflowName(vs.Metadata.ID),
			Description: fmt.Sprintf("Runs library script %s version %s", vs.Metadata.ID, version),
			Version:     version,
			Inputs:      inputs,
			Steps:       []Step{{Name: ScriptRunStepName, Type: StepTypeScript, Config: config}},
		},
		SemanticVersion: *sv,
	}, nil
}

// scriptRunApprovalHash is the approval hash of vs in ownerTenant, the library that holds
// it; an incomplete script version, an empty owner or no hash is refused.
func scriptRunApprovalHash(ownerTenant string, vs *script.VersionedScript) (string, error) {
	if ownerTenant == "" || vs == nil || vs.Metadata == nil || vs.Metadata.Version == nil || vs.Metadata.ID == "" {
		return "", errors.New("build script run workflow: the script version or its owner tenant is incomplete")
	}
	hash := script.ScriptApprovalHash(ownerTenant, vs)
	if hash == "" {
		return "", errors.New("build script run workflow: the script version has no approval hash")
	}
	return hash, nil
}

// scriptRunInputs declares the run inputs of a script's parameters, sorted by name,
// after the required targets input, and maps each parameter to its input.
func scriptRunInputs(params []script.ScriptParameter) ([]InputSpec, map[string]interface{}, error) {
	sorted := append([]script.ScriptParameter(nil), params...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	inputs := []InputSpec{{Name: ScriptRunTargetsInput, Type: InputTypeString, Required: true,
		Description: "The devices to run on, selected inside the run tenant"}}
	paramInputs := make(map[string]interface{}, len(sorted))
	for _, p := range sorted {
		spec := InputSpec{Name: ScriptRunParamInputPrefix + p.Name, Type: InputTypeString, Description: p.Description}
		if len(p.AllowedValues) > 0 {
			spec.Type, spec.Options = InputTypeEnum, append([]string(nil), p.AllowedValues...)
		}
		inputs = append(inputs, spec)
		paramInputs[p.Name] = spec.Name
	}
	if err := ValidateInputSpecs(inputs); err != nil {
		return nil, nil, fmt.Errorf("build script run workflow: a script parameter cannot be a run input: %w", err)
	}
	return inputs, paramInputs, nil
}

// runInputSteps collects the run inputs every script step of steps reads: the
// targets inputs and the parameter inputs. reads is false when no step reads any.
func runInputSteps(steps []Step, depth int, targets, params map[string]bool) (reads bool) {
	if depth > maxScriptWalkDepth {
		return false
	}
	for _, step := range steps {
		if step.Type == StepTypeScript {
			reads = collectRunInputs(step.Config, targets, params) || reads
		}
		reads = runInputSteps(scriptCarrierSteps(step), depth+1, targets, params) || reads
	}
	return reads
}

// collectRunInputs adds the run inputs one script step's config reads.
func collectRunInputs(config map[string]interface{}, targets, params map[string]bool) bool {
	target, hasTarget := config[StepConfigTargetInput].(string)
	if hasTarget {
		targets[target] = true
	}
	mapped, hasParams := config[StepConfigParameterInputs].(map[string]interface{})
	for _, in := range mapped {
		if name, ok := in.(string); ok {
			params[name] = true
		}
	}
	return hasTarget || hasParams
}

// IsLiteralRunInput reports whether v carries no template or variable-reference
// marker: a run input is data, never an expression.
func IsLiteralRunInput(v string) bool {
	return !strings.Contains(v, "{{") && !strings.Contains(v, "${")
}

// CheckRunInputSteps refuses a workflow whose script steps read a run input that is
// not one of its declared inputs: a run input is only ever the caller's value,
// admitted at start, never a variable a step sets. A violation is an *InputsError
// naming every such input.
func CheckRunInputSteps(w Workflow) error {
	targets, params := map[string]bool{}, map[string]bool{}
	if !runInputSteps(w.Steps, 0, targets, params) {
		return nil
	}
	declared := make(map[string]bool, len(w.Inputs))
	for _, in := range w.Inputs {
		declared[in.Name] = true
	}
	var bad []InputFieldError
	for _, read := range []map[string]bool{targets, params} {
		for name := range read {
			if !declared[name] {
				bad = append(bad, InputFieldError{Field: name, Message: "is read by a script step but is not a declared input"})
			}
		}
	}
	return inputsError(bad)
}

// RunTargetInputs returns the names of the run inputs w's script steps read their device
// selector from (target_input), sorted; nil when none does.
func RunTargetInputs(w Workflow) []string {
	targets, params := map[string]bool{}, map[string]bool{}
	runInputSteps(w.Steps, 0, targets, params)
	if len(targets) == 0 {
		return nil
	}
	names := make([]string, 0, len(targets))
	for name := range targets {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// CheckMappedRunInputs refuses parameter mappings of a calling workflow (a workflow
// step, an error workflow or a component) that would set a run input of the called
// workflow's script steps from the caller's variables: every input such a step reads,
// and every param_<name>. A run input is admitted from the start of a run only (a
// person's, or a trigger's stored variables), never taken from variables, which event
// data and any earlier step can set; a calling workflow passes a run input as a literal
// parameter of its own content. A called workflow whose script steps read no run inputs
// is not checked. A violation is an *InputsError naming every such mapping.
func CheckMappedRunInputs(called Workflow, mappings map[string]string) error {
	targets, params := map[string]bool{}, map[string]bool{}
	if len(mappings) == 0 || !runInputSteps(called.Steps, 0, targets, params) {
		return nil
	}
	var bad []InputFieldError
	for name := range mappings {
		if targets[name] || params[name] || strings.HasPrefix(name, ScriptRunParamInputPrefix) {
			bad = append(bad, InputFieldError{Field: name,
				Message: "is a run input of the called workflow; it is never mapped from a variable"})
		}
	}
	return inputsError(bad)
}

// inputsError is nil for no violations, else an *InputsError naming them in order.
func inputsError(bad []InputFieldError) error {
	if len(bad) == 0 {
		return nil
	}
	sort.Slice(bad, func(i, j int) bool { return bad[i].Field < bad[j].Field })
	return &InputsError{Fields: bad}
}

// RunInputSnapshot returns the admitted values of the run inputs w's script steps
// read, taken once at start. A script step reads its targets and parameter values
// only from this snapshot, never from the live variables a step before it can set.
// Nil when no script step reads run inputs.
func RunInputSnapshot(w Workflow, values map[string]interface{}) map[string]interface{} {
	targets, params := map[string]bool{}, map[string]bool{}
	if !runInputSteps(w.Steps, 0, targets, params) {
		return nil
	}
	snapshot := make(map[string]interface{}, len(targets)+len(params))
	for name, v := range values {
		if targets[name] || params[name] {
			snapshot[name] = v
		}
	}
	return snapshot
}

// CheckRunInputs refuses, before a run starts, a workflow whose script steps read a
// run input it does not declare (CheckRunInputSteps), and the run inputs such a step
// must not get: a supplied param_<name> value that no step maps to a parameter (the
// script version does not declare it), and a targets or parameter value that is not a
// literal string. A workflow whose script steps read no run inputs is not checked. A
// violation is an *InputsError naming every field.
func CheckRunInputs(w Workflow, values map[string]interface{}) error {
	if err := CheckRunInputSteps(w); err != nil {
		return err
	}
	targets, params := map[string]bool{}, map[string]bool{}
	if !runInputSteps(w.Steps, 0, targets, params) {
		return nil
	}
	var bad []InputFieldError
	for name, v := range values {
		read := targets[name] || params[name]
		switch {
		case !read && strings.HasPrefix(name, ScriptRunParamInputPrefix):
			bad = append(bad, InputFieldError{Field: name, Message: "is not a parameter of the script version"})
		case read && !isLiteralString(v):
			bad = append(bad, InputFieldError{Field: name, Message: "must be a literal value"})
		}
	}
	return inputsError(bad)
}

func isLiteralString(v interface{}) bool {
	s, ok := v.(string)
	return ok && IsLiteralRunInput(s)
}

const (
	// ApprovalReasonNoApproval is the reason content that needs an approval record is
	// not approved: no approval exists for its exact version and content.
	ApprovalReasonNoApproval = "no approval exists for this exact version and content"
	// ApprovalReasonNotApproved is the reason a caller is shown for every other
	// decision that is not approved (CallerApprovalReason).
	ApprovalReasonNotApproved = "not approved for automation"
	// ApprovalReasonNotOptedIn is the reason a workflow version that does not opt in
	// with preapproved_for_automation is not approved for automation: it names what
	// to add. The field is part of the version's content, so setting it needs a save.
	ApprovalReasonNotOptedIn = "workflow does not request pre-approval for automation: " +
		"set `preapproved_for_automation: true` on the version and save it again"
)

// IsAutomationOptInMissingReason reports whether reason is exactly
// ApprovalReasonNotOptedIn.
func IsAutomationOptInMissingReason(reason string) bool {
	return reason == ApprovalReasonNotOptedIn
}

// CallerApprovalReason is the reason of a decision that is not approved for
// automation as a caller sees it (a trigger set-up refusal, a script step's error).
// Only the reasons that are safe and actionable pass: the missing pre-approval header,
// which names the exact line to add (script.PreapprovalMissingReason), the missing
// workflow opt-in (ApprovalReasonNotOptedIn) and ApprovalReasonNoApproval. Every other reason, which may carry header text or name
// backend state, is ApprovalReasonNotApproved; the caller's logs keep the detail.
func CallerApprovalReason(reason string) string {
	if reason == ApprovalReasonNoApproval || IsAutomationOptInMissingReason(reason) || script.IsPreapprovalMissingReason(reason) {
		return reason
	}
	return ApprovalReasonNotApproved
}
