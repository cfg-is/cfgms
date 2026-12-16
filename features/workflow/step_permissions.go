// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"

	"github.com/cfgis/cfgms/pkg/logging"
)

// Step permissions (Epic #6900). Every workflow version carries a permission list a
// person sets in cfg (the controller's content permission routes). A run never does
// more than its version's list: before any step runs the engine walks every step,
// nested ones included, and refuses the run when a step needs a permission the list
// does not hold. dispatchStep checks each step again as it runs.
//
// A version whose list nobody set ("received": git sync, MSP share-down, import, never
// edited) has no list and no basic set of its own: it runs script steps (each under the
// script basic set) and control flow, and nothing else. A run that names no stored
// version, and every run of an engine built without a lookup, follows the same rule.

// stepRuleKind is what one row of the step permission table says about a step kind.
type stepRuleKind int

const (
	// stepRuleControlFlow steps only decide which nested steps run, or wait: they
	// always run and need no permission. Their nested steps are checked in turn.
	stepRuleControlFlow stepRuleKind = iota + 1
	// stepRuleScript is the library-script step. It always runs; its relay serves
	// (script version list ∩ this version's list) ∪ the script basic set, decided
	// at dispatch from the versions the step pins (api.Server.ContentAPIScope).
	stepRuleScript
	// stepRulePermission steps need permission on the version's list.
	stepRulePermission
)

// stepPermissionRule is one row of the step permission table. A stepRulePermission
// row holds every permission in permissions: the version's list must hold all of them.
type stepPermissionRule struct {
	kind        stepRuleKind
	permissions []string
}

func controlFlowStep() stepPermissionRule { return stepPermissionRule{kind: stepRuleControlFlow} }

// needsPermission is a row whose step needs every permission in ids on the list.
func needsPermission(ids ...string) stepPermissionRule {
	return stepPermissionRule{kind: stepRulePermission, permissions: ids}
}

// Permissions the step kinds of the table need that no other route gates. They are
// permissions of the controller's RBAC registry (features/controller/api/permissions.go)
// and go on a version's list like any other.
const (
	// PermissionRunModule is running a cloud workflow module (a task step).
	PermissionRunModule = "workflow:run-module"
	// PermissionCallExternal is an outbound HTTP, SaaS API or webhook call.
	PermissionCallExternal = "workflow:call-external"
	// PermissionNotify is sending a notification.
	PermissionNotify = "workflow:notify"
	// PermissionCreateApproval is creating an approval gate.
	PermissionCreateApproval = "workflow:create-approval"
	// PermissionWriteClusterPolicy is the cluster-policies write of a resource move.
	PermissionWriteClusterPolicy = "cluster:write-policy"
)

// stepPermissionTable is the one table of step kind -> required permission. Every
// step kind the engine can run has a row (step_permissions_test.go enumerates the
// StepType constants); a kind without a row is refused. Every permission id here is a
// permission of the controller's RBAC registry (a test in features/controller/api
// asserts it).
var stepPermissionTable = map[StepType]stepPermissionRule{
	StepTypeSequential:  controlFlowStep(),
	StepTypeParallel:    controlFlowStep(),
	StepTypeConditional: controlFlowStep(),
	StepTypeDelay:       controlFlowStep(),
	StepTypeFor:         controlFlowStep(),
	StepTypeWhile:       controlFlowStep(),
	StepTypeForeach:     controlFlowStep(),
	StepTypeSwitch:      controlFlowStep(),
	StepTypeTry:         controlFlowStep(),
	StepTypeBreak:       controlFlowStep(),
	StepTypeContinue:    controlFlowStep(),
	StepTypeBarrier:     controlFlowStep(),
	StepTypeSemaphore:   controlFlowStep(),
	StepTypeLock:        controlFlowStep(),
	StepTypeWaitGroup:   controlFlowStep(),
	StepTypeFanOut:      controlFlowStep(),
	StepTypeFanIn:       controlFlowStep(),
	StepTypeTransform:   controlFlowStep(),

	StepTypeScript: {kind: stepRuleScript},

	// Device configuration writes.
	StepTypeSetHARole: needsPermission("steward:write-config"),
	// A resource move writes the device half (steward config) and the cluster-policies half.
	StepTypeMoveResourceToCluster: needsPermission("steward:write-config", PermissionWriteClusterPolicy),
	// A child workflow runs under its own version's list; starting it needs this.
	StepTypeWorkflow:      needsPermission("workflow:execute"),
	StepTypeComposite:     needsPermission("workflow:execute"),
	StepTypeErrorWorkflow: needsPermission("workflow:execute"),
	// Reads steward state.
	StepTypeQueryRingHealth: needsPermission("steward:list"),

	// Steps that reach beyond the controller or other people.
	StepTypeTask:     needsPermission(PermissionRunModule),
	StepTypeHTTP:     needsPermission(PermissionCallExternal),
	StepTypeAPI:      needsPermission(PermissionCallExternal),
	StepTypeWebhook:  needsPermission(PermissionCallExternal),
	StepTypeNotify:   needsPermission(PermissionNotify),
	StepTypeApproval: needsPermission(PermissionCreateApproval),
}

// workflowErrorWorkflowsPermission is what a workflow-level error_workflows entry
// needs: it names other workflows to run, as an error_workflow step does.
const workflowErrorWorkflowsPermission = "workflow:execute"

// StepPermissionIDs returns every permission id the step permission table names,
// sorted and without duplicates.
func StepPermissionIDs() []string {
	seen := map[string]bool{workflowErrorWorkflowsPermission: true}
	for _, rule := range stepPermissionTable {
		for _, id := range rule.permissions {
			seen[id] = true
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// ContentPermissionLookup reads the permission list of one workflow version: the
// version (id, semantic version) held in ownerTenant's library, whose canonical
// content hash (CanonicalWorkflowHash) is contentHash. edited is true only when a
// person set a list bound to exactly that content; items are then the list. An error
// refuses the run.
type ContentPermissionLookup func(ctx context.Context, ownerTenant, id, version, contentHash string) (edited bool, items []string, err error)

// WithContentPermissionLookup gives the engine the reader of workflow version
// permission lists. Without one every run follows the received rule.
func WithContentPermissionLookup(lookup ContentPermissionLookup) EngineOption {
	return func(e *Engine) { e.contentPerms = lookup }
}

// ErrStepNotPermitted is matched (errors.Is) by a *StepPermissionError.
var ErrStepNotPermitted = errors.New("step is not permitted by the workflow version's permission list")

// ErrStepPermissionsUnavailable is returned when the permission list of the version a
// run names cannot be read. The run is refused.
var ErrStepPermissionsUnavailable = errors.New("the workflow version's permission list could not be read")

// StepPermissionError names a step the version's permission list does not allow.
// Permission is the permission it needs, empty when the step is refused for another
// reason (Reason).
type StepPermissionError struct {
	Path       string
	Type       StepType
	Permission string
	Reason     string
}

func (e *StepPermissionError) Error() string {
	if e.Permission != "" {
		return fmt.Sprintf("step %q (type %q) needs permission %q, which is not on the workflow version's permission list",
			e.Path, e.Type, e.Permission)
	}
	return fmt.Sprintf("step %q (type %q) is refused: %s", e.Path, e.Type, e.Reason)
}

// Is makes errors.Is(err, ErrStepNotPermitted) true.
func (e *StepPermissionError) Is(target error) bool { return target == ErrStepNotPermitted }

// stepPermsSource names the version whose list governs a run, so a resumed run reads
// the list again. DefinitionHash is the hash of the definition the run was admitted
// with (definitionHash); a resume refuses a checkpoint that holds another. It carries
// no list items.
type stepPermsSource struct {
	Owner          string `json:"owner"`
	Name           string `json:"name"`
	Version        string `json:"version"`
	ContentHash    string `json:"content_hash"`
	DefinitionHash string `json:"definition_hash"`
}

// stepGrant is the list a run resolved at start (or resume). It is never persisted.
type stepGrant struct {
	source *stepPermsSource
	edited bool
	items  map[string]bool
}

// receivedStepGrant is the grant of a received version and of a run that names none.
func receivedStepGrant(source *stepPermsSource) *stepGrant {
	return &stepGrant{source: source, items: map[string]bool{}}
}

// decide returns the refusal of one step kind under g, or nil. A nil g is received.
func (g *stepGrant) decide(path string, t StepType) *StepPermissionError {
	rule, ok := stepPermissionTable[t]
	if !ok {
		return &StepPermissionError{Path: path, Type: t, Reason: "the step type has no row in the step permission table"}
	}
	edited := g != nil && g.edited
	switch rule.kind {
	case stepRuleControlFlow, stepRuleScript:
		return nil
	}
	missing := rule.permissions[0]
	if edited {
		missing = ""
		for _, id := range rule.permissions {
			if !g.items[id] {
				missing = id
				break
			}
		}
		if missing == "" {
			return nil
		}
	}
	return &StepPermissionError{Path: path, Type: t, Permission: missing}
}

// checkWorkflow walks every step of workflow, nested steps and fan-out worker
// templates included, and returns the first refusal, or nil.
func (g *stepGrant) checkWorkflow(workflow Workflow) error {
	if len(workflow.ErrorWorkflows) > 0 {
		if err := g.checkPermission(workflow.Name+"/error_workflows", StepTypeErrorWorkflow); err != nil {
			return err
		}
	}
	return g.checkSteps(workflow.Steps, "", 0)
}

// checkPermission is decide as an error value (a nil *StepPermissionError is a nil error).
func (g *stepGrant) checkPermission(path string, t StepType) error {
	if refusal := g.decide(path, t); refusal != nil {
		return refusal
	}
	return nil
}

func (g *stepGrant) checkSteps(steps []Step, parent string, depth int) error {
	for _, step := range steps {
		path := step.Name
		if parent != "" {
			path = parent + "/" + step.Name
		}
		if depth > maxScriptWalkDepth {
			return &StepPermissionError{Path: path, Type: step.Type, Reason: "steps are nested too deeply"}
		}
		if err := g.checkPermission(path, step.Type); err != nil {
			return err
		}
		if err := g.checkSteps(scriptCarrierSteps(step), path, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// permissionVersionKey keys the version a caller names only for its permission list.
type permissionVersionKey struct{}

type permissionVersion struct {
	vw    *VersionedWorkflow
	owner string
}

// WithPermissionListOf returns a context naming vw, stored in ownerTenant, as the
// version whose permission list governs the run the caller is about to start, without
// naming it for publication (WithExecutingVersion, which names the list too). A start
// that runs a stored version with neither (the registration hook, an automation grant
// run) would otherwise follow the received rule. It applies to that run only.
func WithPermissionListOf(ctx context.Context, vw *VersionedWorkflow, ownerTenant string) context.Context {
	if vw == nil {
		return ctx
	}
	return context.WithValue(ctx, permissionVersionKey{}, &permissionVersion{vw: vw, owner: ownerTenant})
}

// takePermissionVersion returns the version ctx names for its list and a context that
// names none, so a nested run never inherits it.
func takePermissionVersion(ctx context.Context) (*permissionVersion, context.Context) {
	pv, _ := ctx.Value(permissionVersionKey{}).(*permissionVersion)
	if pv == nil {
		return nil, ctx
	}
	return pv, context.WithValue(ctx, permissionVersionKey{}, (*permissionVersion)(nil))
}

// permissionSourceOf is the version whose list governs a run: the executing version the
// caller named, else the one named only for its list, else none. owner defaults to the
// run tenant.
func permissionSourceOf(version *VersionedWorkflow, versionOwner string, named *permissionVersion, runTenant string) (*VersionedWorkflow, string) {
	if version == nil && named != nil {
		version, versionOwner = named.vw, named.owner
	}
	if version != nil && versionOwner == "" {
		versionOwner = runTenant
	}
	return version, versionOwner
}

// resolveStepGrant reads the list of the version that governs a run of workflow. The
// list applies only when workflow is that version's definition; otherwise, with no
// version, or with no lookup, the run is received. A version without a canonical hash
// cannot be bound to a list, so it is received too. A lookup failure is an error.
func (e *Engine) resolveStepGrant(ctx context.Context, workflow Workflow, vw *VersionedWorkflow, owner string) (*stepGrant, error) {
	if vw == nil || e.contentPerms == nil || owner == "" ||
		vw.Name != workflow.Name || !reflect.DeepEqual(vw.Steps, workflow.Steps) {
		return receivedStepGrant(nil), nil
	}
	hash, err := CanonicalWorkflowHash(vw)
	if err != nil {
		e.logger.WarnCtx(ctx, "Workflow version has no canonical hash; it runs as received",
			"operation", "workflow_step_permissions",
			"workflow", logging.SanitizeLogValue(vw.Name),
			"error", logging.SanitizeLogValue(err.Error()))
		return receivedStepGrant(nil), nil
	}
	// An empty definition hash (no canonical form) makes a later resume refuse.
	defHash, _ := definitionHash(workflow)
	source := &stepPermsSource{Owner: owner, Name: vw.Name, Version: vw.SemanticVersion.String(), ContentHash: hash, DefinitionHash: defHash}
	return e.lookupStepGrant(ctx, source)
}

// lookupStepGrant reads the list of source through the engine's lookup.
func (e *Engine) lookupStepGrant(ctx context.Context, source *stepPermsSource) (*stepGrant, error) {
	if source == nil || e.contentPerms == nil {
		return receivedStepGrant(source), nil
	}
	edited, items, err := e.contentPerms(ctx, source.Owner, source.Name, source.Version, source.ContentHash)
	if err != nil {
		e.logger.WarnCtx(ctx, "Workflow version permission list could not be read; the run is refused",
			"operation", "workflow_step_permissions",
			"workflow", logging.SanitizeLogValue(source.Name),
			"error", logging.SanitizeLogValue(err.Error()))
		// The store's error stays in the sanitized log: the returned error is persisted
		// with the refused execution, which run-tenant readers can read.
		return nil, ErrStepPermissionsUnavailable
	}
	g := receivedStepGrant(source)
	g.edited = edited
	if edited {
		for _, it := range items {
			g.items[it] = true
		}
	}
	return g, nil
}

// checkDispatchedStep checks one step again as it is dispatched. A step that needs a
// permission is checked against the version's list
// read again now, so a list narrowed while the run goes on stops the later steps; a
// read error refuses the step. Control flow and script steps are checked against the
// grant the run resolved at start or resume.
func (e *Engine) checkDispatchedStep(ctx context.Context, execution *WorkflowExecution, step Step) error {
	grant := execution.stepPerms
	if grant.needsFreshList(step.Type) {
		fresh, err := e.lookupStepGrant(ctx, grant.source)
		if err != nil {
			return err
		}
		grant = fresh
	}
	return grant.checkPermission(step.Name, step.Type)
}

// needsFreshList reports whether a step of kind t is checked against the list read
// again at dispatch: it needs a permission, and the run names a version whose list
// can change. A received run (no source) has nothing to read.
func (g *stepGrant) needsFreshList(t StepType) bool {
	if g == nil || g.source == nil {
		return false
	}
	rule, ok := stepPermissionTable[t]
	return ok && rule.kind == stepRulePermission
}

// ErrResumedDefinitionChanged is returned when a suspended run's checkpoint does not
// hold the definition the run was admitted with. The run is refused.
var ErrResumedDefinitionChanged = errors.New("the suspended run's definition is not the one its permission list was read for")

// definitionHash is the canonical hash of the definition an execution runs, with the
// step IDs the engine assigns at start: the form a checkpoint keeps.
func definitionHash(workflow Workflow) (string, error) {
	def := workflow
	def.Steps = CloneSteps(workflow.Steps)
	AssignStepIDs(def.Steps)
	return CanonicalWorkflowHash(&VersionedWorkflow{Workflow: def})
}

// admitStepPermissions resolves the list of the version that governs a run of workflow
// in runTenant and walks every step against it, before any step runs. version and
// owner are the executing version the caller named; named is the version named only
// for its list (WithPermissionListOf).
func (e *Engine) admitStepPermissions(ctx context.Context, workflow Workflow, version *VersionedWorkflow, owner string, named *permissionVersion, runTenant string) (*stepGrant, error) {
	vw, vwOwner := permissionSourceOf(version, owner, named, runTenant)
	grant, err := e.resolveStepGrant(ctx, workflow, vw, vwOwner)
	if err != nil {
		return nil, err
	}
	if err := grant.checkWorkflow(workflow); err != nil {
		return nil, err
	}
	return grant, nil
}

// resumeStepPermissions refuses a checkpoint whose definition is not the one the run
// was admitted with, reads the list of the version the suspended run named again (it
// is not persisted with the run) and walks the steps left to run against it. It
// returns the refusal, or nil once execution carries the grant.
func (e *Engine) resumeStepPermissions(ctx context.Context, execution *WorkflowExecution, source *stepPermsSource, workflow Workflow, tail []Step) error {
	if source != nil {
		if got, err := definitionHash(workflow); err != nil || got != source.DefinitionHash {
			return ErrResumedDefinitionChanged
		}
	}
	grant, err := e.lookupStepGrant(ctx, source)
	if err != nil {
		return err
	}
	if err := grant.checkSteps(tail, "", 0); err != nil {
		return err
	}
	execution.stepPerms = grant
	return nil
}

// stepPermsSourceOf is the version source a suspended run's checkpoint keeps, or nil.
func stepPermsSourceOf(execution *WorkflowExecution) *stepPermsSource {
	if execution.stepPerms == nil || execution.stepPerms.source == nil {
		return nil
	}
	c := *execution.stepPerms.source
	return &c
}

// ListVersion names a stored workflow version whose permission list governs a run:
// version Version of workflow Name held in Owner's library, whose canonical content
// hash is ContentHash.
type ListVersion struct {
	Owner       string
	Name        string
	Version     string
	ContentHash string
}

// PermissionListVersion returns the stored version whose permission list governs
// execution, or nil for a run that names none (it follows the received rule). A
// script step pins it with its queued commands: the API scope of a step's relay is
// decided at dispatch from the script version's list and this version's list.
func (execution *WorkflowExecution) PermissionListVersion() *ListVersion {
	source := stepPermsSourceOf(execution)
	if source == nil {
		return nil
	}
	return &ListVersion{Owner: source.Owner, Name: source.Name, Version: source.Version, ContentHash: source.ContentHash}
}
