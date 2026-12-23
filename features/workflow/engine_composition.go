// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cfgis/cfgms/pkg/logging"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// executeWorkflowStep executes a nested workflow step
func (e *Engine) executeWorkflowStep(ctx context.Context, step Step, execution *WorkflowExecution) error {
	if step.WorkflowCall == nil {
		return NewWorkflowError(
			ErrorCodeValidation,
			"workflow step missing workflow call configuration",
			step.Name,
			step.Type,
			fmt.Errorf("workflow call configuration is nil"),
		).WithVariableState(execution.GetVariables())
	}

	workflowConfig := step.WorkflowCall
	logger := e.logger.WithField("step", step.Name).WithField("step_type", "workflow")

	// Validate workflow specification
	if workflowConfig.WorkflowPath != "" {
		return NewWorkflowError(
			ErrorCodeValidation,
			ErrFilesystemWorkflowReference.Error(),
			step.Name,
			step.Type,
			ErrFilesystemWorkflowReference,
		).WithVariableState(execution.GetVariables())
	}
	if workflowConfig.WorkflowName == "" {
		return NewWorkflowError(
			ErrorCodeValidation,
			"workflow step must specify workflow_name",
			step.Name,
			step.Type,
			fmt.Errorf("no workflow specified"),
		).WithVariableState(execution.GetVariables())
	}

	// Create nested workflow
	var nestedWorkflow Workflow
	var err error

	nestedWorkflow, ctx, err = e.loadWorkflowByName(ctx, execution, workflowConfig.WorkflowName)
	if err != nil {
		return NewWorkflowError(
			ErrorCodeValidation,
			loadFailureMessage(workflowConfig.WorkflowName, err),
			step.Name,
			step.Type,
			err,
		).WithVariableState(execution.GetVariables())
	}
	logger.Debug("Loaded workflow by name",
		"workflow_name", workflowConfig.WorkflowName)

	// Prepare nested workflow parameters
	nestedParameters := make(map[string]interface{})

	// Apply direct parameters
	for key, value := range workflowConfig.Parameters {
		nestedParameters[key] = value
	}

	// Apply parameter mappings (map current variables to nested workflow parameters)
	if err := applyParameterMappings(nestedWorkflow, workflowConfig.ParameterMappings, execution, nestedParameters,
		func(nestedParam, currentVar string) {
			logger.Warn("Parameter mapping source variable not found",
				"nested_param", nestedParam,
				"current_var", currentVar)
		}); err != nil {
		return NewWorkflowError(ErrorCodeValidation, err.Error(), step.Name, step.Type, err).
			WithVariableState(execution.GetVariables())
	}

	logger.InfoCtx(ctx, "Executing nested workflow",
		"operation", "nested_workflow_execute",
		"nested_workflow", nestedWorkflow.Name,
		"parameter_count", len(nestedParameters),
		"async", workflowConfig.Async)

	// Execute nested workflow
	var nestedExecution *WorkflowExecution
	if workflowConfig.Async {
		// Asynchronous execution
		nestedExecution, err = e.executeNestedWorkflowAsync(ctx, nestedWorkflow, nestedParameters, workflowConfig.Timeout)
	} else {
		// Synchronous execution
		nestedExecution, err = e.executeNestedWorkflowSync(ctx, nestedWorkflow, nestedParameters, workflowConfig.Timeout)
	}

	if err != nil {
		return NewWorkflowError(
			ErrorCodeStepExecution,
			fmt.Sprintf("nested workflow execution failed: %v", err),
			step.Name,
			step.Type,
			err,
		).WithVariableState(execution.GetVariables())
	}

	applyNestedOutputMappings(logger, workflowConfig.OutputMappings, nestedExecution, execution)

	logger.InfoCtx(ctx, "Nested workflow completed successfully",
		"operation", "nested_workflow_complete",
		"nested_workflow", nestedWorkflow.Name,
		"status", nestedExecution.GetStatus())

	return nil
}

// applyNestedOutputMappings maps the nested workflow's outputs back onto the calling
// execution's variables (current variable name to nested variable name).
func applyNestedOutputMappings(logger *logging.ModuleLogger, mappings map[string]string, nested, execution *WorkflowExecution) {
	if len(mappings) == 0 {
		return
	}
	logger.Debug("Applying output mappings", "mapping_count", len(mappings))
	for currentVar, nestedVar := range mappings {
		value, exists := nested.GetVariable(nestedVar)
		if !exists {
			logger.Warn("Output mapping source variable not found in nested workflow",
				"current_var", currentVar,
				"nested_var", nestedVar)
			continue
		}
		execution.SetVariable(currentVar, value)
		logger.Debug("Mapped output variable",
			"current_var", currentVar,
			"nested_var", nestedVar,
			"value", logging.SanitizeLogValue(fmt.Sprint(value)))
	}
}

// executeNestedWorkflowSync executes a nested workflow synchronously
//
// ExecuteWorkflow only starts an execution, so this waits for the nested
// execution to finish (or the context to end) before returning: the caller maps
// the nested outputs and propagates its failure (Issue #4638). It previously
// returned at once, so outputs were read before the nested workflow ran, its
// failure never reached the caller, and a timeout's deferred cancel stopped the
// nested execution as soon as it started.
func (e *Engine) executeNestedWorkflowSync(ctx context.Context, workflow Workflow, parameters map[string]interface{}, timeout time.Duration) (*WorkflowExecution, error) {
	execCtx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		execCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	execution, err := e.ExecuteWorkflow(execCtx, workflow, parameters)
	if err != nil {
		return nil, err
	}

	select {
	case <-execution.Done:
	case <-execCtx.Done():
		if execution.Cancel != nil {
			execution.Cancel()
		}
		return execution, execCtx.Err()
	}
	if execution.GetStatus() != StatusCompleted {
		return execution, fmt.Errorf("nested workflow '%s' %s: %s", workflow.Name, execution.GetStatus(), execution.GetError())
	}
	return execution, nil
}

// executeNestedWorkflowAsync executes a nested workflow asynchronously
func (e *Engine) executeNestedWorkflowAsync(ctx context.Context, workflow Workflow, parameters map[string]interface{}, timeout time.Duration) (*WorkflowExecution, error) {
	// For async execution, we start the workflow and return immediately
	// The caller can check the status later if needed

	// The child runs beside its parent: it holds one branch of a grant-bound run until
	// it ends.
	releaseBranch, err := e.holdBranches(ctx, Step{Name: workflow.Name, Type: StepTypeWorkflow}, 1)
	if err != nil {
		return nil, err
	}

	// Create timeout context if specified
	var execCtx context.Context
	var cancel context.CancelFunc

	if timeout > 0 {
		execCtx, cancel = context.WithTimeout(ctx, timeout)
	} else {
		execCtx = ctx
	}

	// Start async execution
	execution, err := e.ExecuteWorkflow(execCtx, workflow, parameters)
	if err != nil {
		releaseBranch()
		if cancel != nil {
			cancel()
		}
		return nil, err
	}
	releaseWhenDone(execution, releaseBranch)

	// Release the timeout context when the execution finishes to avoid leaking resources.
	if cancel != nil {
		go func() {
			<-execution.Done
			cancel()
		}()
	}

	return execution, nil
}

// ErrFilesystemWorkflowReference refuses a workflow_path reference (Issue
// #4638). A workflow definition is author-supplied data, so a path in it must
// never be resolved against the controller's filesystem; composed workflows are
// referenced by workflow_name and resolved from the execution tenant's store.
var ErrFilesystemWorkflowReference = errors.New("workflow_path is not supported: reference a stored workflow by workflow_name")

// maxWorkflowNestingDepth bounds how deep composed workflows may call one
// another, counting the outermost workflow (Issue #4638). Together with the
// cycle check it keeps a stored definition from recursing without bound — a
// workflow that names itself, A→B→A, or an arbitrarily long chain would
// otherwise grow goroutines and memory on the controller until it failed.
const maxWorkflowNestingDepth = 8

// maxComposedWorkflowsPerExecution bounds how many composed workflows one
// top-level execution may start in total, across every nesting level and
// branch (Issue #4638). Depth and cycle checks alone leave breadth unbounded:
// eight distinct workflows each calling the next fifty times start 50^7
// executions without repeating a name or exceeding the depth limit.
const maxComposedWorkflowsPerExecution = 64

// MaxBoundWorkflowCalls bounds how many distinct workflows one published version may
// call (ResolveWorkflowBindings): publishing a version that calls more is refused before
// any called workflow is read, so one publish reads and verifies at most this many called workflows.
// It equals maxComposedWorkflowsPerExecution, the most composed workflows one execution
// may start.
const MaxBoundWorkflowCalls = maxComposedWorkflowsPerExecution

// composedWorkflowBudgetKey carries the count of composed workflows started
// under one top-level execution. The outermost ExecuteWorkflow creates it and
// every nested execution inherits it through its context.
type composedWorkflowBudgetKey struct{}

// withComposedWorkflowBudget returns ctx carrying a composed-workflow counter,
// creating one only when ctx has none — so a nested execution shares its
// top-level execution's counter.
func withComposedWorkflowBudget(ctx context.Context) context.Context {
	if _, ok := ctx.Value(composedWorkflowBudgetKey{}).(*atomic.Int64); ok {
		return ctx
	}
	return context.WithValue(ctx, composedWorkflowBudgetKey{}, new(atomic.Int64))
}

// workflowCallChainKey carries the names of the composed workflows an execution
// is nested inside, outermost first. Nested executions derive their context
// from their caller's, so the chain follows the composition.
type workflowCallChainKey struct{}

// enterComposedWorkflow returns ctx with name appended to the call chain, or an
// error when name is already on the chain (a cycle) or the chain is already at
// maxWorkflowNestingDepth.
func enterComposedWorkflow(ctx context.Context, execution *WorkflowExecution, name string) (context.Context, error) {
	chain, _ := ctx.Value(workflowCallChainKey{}).([]string)
	if len(chain) == 0 && execution != nil && execution.WorkflowName != "" {
		chain = []string{execution.WorkflowName}
	}
	for _, called := range chain {
		if called == name {
			return ctx, fmt.Errorf("workflow '%s' is already running in this call chain (%s -> %s)", name, strings.Join(chain, " -> "), name)
		}
	}
	if len(chain) >= maxWorkflowNestingDepth {
		return ctx, fmt.Errorf("workflow '%s' would nest deeper than %d composed workflows", name, maxWorkflowNestingDepth)
	}
	if budget, ok := ctx.Value(composedWorkflowBudgetKey{}).(*atomic.Int64); ok {
		if budget.Add(1) > maxComposedWorkflowsPerExecution {
			return ctx, fmt.Errorf("workflow '%s' would exceed %d composed workflows in one execution", name, maxComposedWorkflowsPerExecution)
		}
	}
	next := make([]string, 0, len(chain)+1)
	next = append(append(next, chain...), name)
	return context.WithValue(ctx, workflowCallChainKey{}, next), nil
}

// loadWorkflowByName resolves a workflow referenced by name from within
// execution, and returns the context the composed workflow must run under (the
// call chain extended with it). A run whose verified Publication binds the workflows
// it calls (callsBound) resolves name only at the version its binding names
// (resolveBoundCall), whatever started the run, and starts it as that stored version
// (withBoundCall): its own verified Publication then governs its own calls and script
// steps. Any other run, with a WorkflowResolver set (the controller), resolves the
// latest version of name, only in the tenant that owns the execution's definition: the
// owner tenant its run record names when the version is held by an ancestor, otherwise
// the execution's authenticated tenant. A run tenant therefore never substitutes a
// workflow of its own for a step of a definition it does not own. The resolved version
// then passes the ComposedWorkflowCheck, when one is set. Every way a run calls another
// workflow loads it here: a workflow step, an error_workflow step and a composite
// component, each also when it runs asynchronously. Without a resolver an unbound run
// reads the in-memory registry populated by RegisterWorkflow. On error ctx is returned
// unchanged.
func (e *Engine) loadWorkflowByName(ctx context.Context, execution *WorkflowExecution, name string) (Workflow, context.Context, error) {
	if strings.HasPrefix(name, ScriptRunWorkflowPrefix) {
		// A script-run workflow is derived from the script library for a run of its own;
		// a stored version of the name is never read, so none is ever composed.
		return Workflow{}, ctx, fmt.Errorf("workflow '%s' is the one-step workflow of a library script and cannot be called from another workflow", name)
	}
	nestedCtx, err := enterComposedWorkflow(ctx, execution, name)
	if err != nil {
		return Workflow{}, ctx, err
	}

	e.mutex.RLock()
	resolver, exact, check := e.workflowResolver, e.workflowVersionResolver, e.composedWorkflowCheck
	w, ok := e.workflows[name]
	e.mutex.RUnlock()
	if execution != nil && execution.callsBound {
		resolved, owner, err := resolveBoundCall(ctx, execution, exact, check, name)
		if err != nil {
			return Workflow{}, ctx, e.refuseCalledVersion(ctx, name, err)
		}
		return resolved.Workflow, withBoundCall(nestedCtx, resolved, owner), nil
	}
	if resolver != nil {
		resolved, owner, err := resolveComposedWorkflow(ctx, execution, resolver, check, name)
		if err != nil {
			return Workflow{}, ctx, err
		}
		return resolved.Workflow, composedStart(nestedCtx, resolved, owner), nil
	}
	if !ok {
		return Workflow{}, ctx, fmt.Errorf("workflow '%s' not found in registry", name)
	}
	return w, nestedCtx, nil
}

// composedStart names how a version resolved at the latest version of its name (a
// person's own run of an unpublished version) starts. A published one starts as the
// published version it is (withBoundCall): its own Publication must verify at admission,
// its script steps run under it and its own calls follow its own bindings. An
// unpublished one runs under its own version's permission list only.
func composedStart(ctx context.Context, resolved *VersionedWorkflow, owner string) context.Context {
	if resolved.Publication != nil {
		return withBoundCall(ctx, resolved, owner)
	}
	return WithPermissionListOf(ctx, resolved, owner)
}

// resolveComposedWorkflow resolves name through resolver in the tenant that owns
// execution's definition, which it returns, and passes the resolved version through
// check (when set) before anything of it runs: the called version passes the same
// checks as the version that calls it.
func resolveComposedWorkflow(ctx context.Context, execution *WorkflowExecution, resolver WorkflowResolver,
	check ComposedWorkflowCheck, name string) (*VersionedWorkflow, string, error) {
	if execution == nil || execution.TenantID == "" {
		return nil, "", fmt.Errorf("workflow '%s' cannot be resolved: execution has no authenticated tenant", name)
	}
	owner := execution.DefinitionTenant()
	resolved, err := resolver(ctx, owner, name)
	if err == nil && resolved == nil {
		err = fmt.Errorf("workflow '%s' not found", name)
	}
	if err == nil && check != nil {
		err = check(ctx, execution, owner, resolved)
	}
	if err != nil {
		return nil, "", err
	}
	return resolved, owner, nil
}

// resolveBoundCall resolves name for a run whose verified Publication binds its calls:
// exactly the version execution's binding names, through exact, in the tenant that owns
// execution's definition (returned), whose canonical content hash and own workflow
// bindings hash must be the bound ones (matchesBinding); the version then passes check
// (when set), which verifies its own Publication now. A name the Publication binds no
// version of is ErrCalledWorkflowNotBound; a bound version that is gone, is not the bound
// content or whose own workflow bindings do not hash to the bound bindings hash is
// ErrCalledWorkflowNotVerified.
func resolveBoundCall(ctx context.Context, execution *WorkflowExecution, exact WorkflowVersionResolver,
	check ComposedWorkflowCheck, name string) (*VersionedWorkflow, string, error) {
	if execution.TenantID == "" {
		return nil, "", fmt.Errorf("workflow '%s' cannot be resolved: execution has no authenticated tenant", name)
	}
	binding, ok := execution.boundCall(name)
	if !ok {
		return nil, "", fmt.Errorf("workflow '%s': %w", name, ErrCalledWorkflowNotBound)
	}
	if exact == nil {
		return nil, "", fmt.Errorf("workflow '%s' cannot be resolved at its bound version: %w", name, ErrCalledWorkflowNotVerified)
	}
	owner := execution.DefinitionTenant()
	resolved, err := readBoundVersion(ctx, exact, owner, binding)
	if err == nil {
		err = matchesBinding(resolved, binding)
	}
	if err == nil && check != nil {
		err = check(ctx, execution, owner, resolved)
	}
	if err != nil {
		return nil, "", err
	}
	return resolved, owner, nil
}

// readBoundVersion reads exactly the version binding names from owner through exact. A
// version that is absent is "not stored"; a read that failed keeps its error for the
// controller's log (refuseCalledVersion logs it sanitized), and the run carries only the
// generic sentence. Both wrap ErrCalledWorkflowNotVerified.
func readBoundVersion(ctx context.Context, exact WorkflowVersionResolver, owner string, binding WorkflowBinding) (*VersionedWorkflow, error) {
	resolved, err := exact(ctx, owner, binding.Name, binding.Version)
	if err != nil && !errors.Is(err, cfgconfig.ErrConfigNotFound) {
		return nil, fmt.Errorf("workflow '%s' version %s could not be read (%v): %w", binding.Name, binding.Version, err, ErrCalledWorkflowNotVerified)
	}
	if err != nil || resolved == nil {
		return nil, fmt.Errorf("workflow '%s' version %s is not stored: %w", binding.Name, binding.Version, ErrCalledWorkflowNotVerified)
	}
	return resolved, nil
}

// applyParameterMappings copies each variable of execution that mappings names into params,
// under the called workflow's parameter name, after refusing a mapping onto a run input of
// the called workflow's script steps (CheckMappedRunInputs): a run input is never mapped
// from a variable. missing, when set, is told each mapping whose variable is not set.
func applyParameterMappings(called Workflow, mappings map[string]string, execution *WorkflowExecution,
	params map[string]interface{}, missing func(param, variable string)) error {
	if err := CheckMappedRunInputs(called, mappings); err != nil {
		return err
	}
	for param, variable := range mappings {
		value, exists := execution.GetVariable(variable)
		switch {
		case exists:
			params[param] = value
		case missing != nil:
			missing(param, variable)
		}
	}
	return nil
}

// loadFailureMessage is the message of a workflow step whose called workflow did not
// load: a refused bound call carries its one sentence alone (the name stays in the
// controller's log), anything else names the workflow.
func loadFailureMessage(name string, err error) string {
	if isCalledVersionRefusal(err) {
		return err.Error()
	}
	return fmt.Sprintf("failed to load workflow '%s': %v", name, err)
}

// errorWorkflowParameters builds an error workflow's parameters: the step's direct
// parameters, its mappings from the failed execution's variables (never onto a run input
// of the error workflow's script steps), then the failed run's identity and error
// (addErrorContext), refused when one of those names is a run input of its script steps.
func errorWorkflowParameters(errorWorkflow Workflow, config *ErrorWorkflowConfig, execution *WorkflowExecution) (map[string]interface{}, error) {
	parameters := make(map[string]interface{}, len(config.Parameters))
	for key, value := range config.Parameters {
		parameters[key] = value
	}
	if err := applyParameterMappings(errorWorkflow, config.ParameterMappings, execution, parameters, nil); err != nil {
		return nil, err
	}
	if err := CheckMappedRunInputs(errorWorkflow, errorContextInputs); err != nil {
		return nil, err
	}
	addErrorContext(parameters, execution)
	return parameters, nil
}

// errorContextInputs are the parameters addErrorContext sets on an error workflow. A
// called workflow whose script steps read a run input of one of these names is refused
// (CheckMappedRunInputs): the failed run's error text is never a run input.
var errorContextInputs = map[string]string{
	"original_execution_id": "", "original_workflow": "", "error_message": "", "error_details": "",
}

// addErrorContext adds the failed execution's identity and error to the parameters of an
// error workflow, where they become run variables. The error details are the scrubbed
// copy: a run variable is served by execution reads, so it carries no stack frames or
// variable snapshot.
func addErrorContext(parameters map[string]interface{}, execution *WorkflowExecution) {
	parameters["original_execution_id"] = execution.ID
	parameters["original_workflow"] = execution.WorkflowName
	if execution.GetError() != "" {
		parameters["error_message"] = execution.GetError()
	}
	if errorDetails := execution.GetErrorDetails(); errorDetails != nil {
		parameters["error_details"] = scrubErrorDetails(errorDetails)
	}
}

// executeErrorWorkflowStep executes a custom error workflow step
func (e *Engine) executeErrorWorkflowStep(ctx context.Context, step Step, execution *WorkflowExecution) error {
	if step.ErrorWorkflow == nil {
		return NewWorkflowError(
			ErrorCodeValidation,
			"error workflow configuration is required",
			step.Name,
			step.Type,
			fmt.Errorf("error workflow configuration is nil"),
		).WithVariableState(execution.GetVariables())
	}

	config := step.ErrorWorkflow

	// Load the error handling workflow
	var errorWorkflow Workflow
	var err error

	switch {
	case config.WorkflowPath != "":
		return NewWorkflowError(
			ErrorCodeValidation,
			ErrFilesystemWorkflowReference.Error(),
			step.Name,
			step.Type,
			ErrFilesystemWorkflowReference,
		).WithVariableState(execution.GetVariables())
	case config.WorkflowName != "":
		errorWorkflow, ctx, err = e.loadWorkflowByName(ctx, execution, config.WorkflowName)
	default:
		return NewWorkflowError(
			ErrorCodeValidation,
			"workflow_name must be specified",
			step.Name,
			step.Type,
			fmt.Errorf("no workflow specification provided"),
		).WithVariableState(execution.GetVariables())
	}

	if err != nil {
		return NewWorkflowError(
			ErrorCodeValidation,
			fmt.Sprintf("failed to load error workflow: %v", err),
			step.Name,
			step.Type,
			err,
		).WithVariableState(execution.GetVariables())
	}

	e.logger.Info("Executing error workflow", "step", step.Name, "error_workflow", errorWorkflow.Name)

	parameters, err := errorWorkflowParameters(errorWorkflow, config, execution)
	if err != nil {
		return fmt.Errorf("step %s: error workflow: %w", step.Name, err)
	}

	// Execute the error workflow
	var errorExecution *WorkflowExecution
	if config.Async {
		// Execute asynchronously
		errorExecution, err = e.executeErrorWorkflowAsync(ctx, errorWorkflow, parameters, config.Timeout)
	} else {
		// Execute synchronously
		errorExecution, err = e.executeErrorWorkflowSync(ctx, errorWorkflow, parameters, config.Timeout)
	}

	if err != nil {
		return fmt.Errorf("step %s: error workflow execution failed: %w", step.Name, err)
	}

	// Apply output mappings
	for errorVar, targetVar := range config.OutputMappings {
		if value, exists := errorExecution.GetVariable(errorVar); exists {
			execution.SetVariable(targetVar, value)
		}
	}

	e.logger.Info("Error workflow completed", "step", step.Name, "error_workflow", errorWorkflow.Name, "status", errorExecution.GetStatus())

	// Handle recovery action (but don't apply it here - that should be done by the caller)
	// Just store the recovery action for the caller to use
	execution.SetVariable(step.Name+"_recovery_action", config.RecoveryAction)

	return nil
}

// executeErrorWorkflowSync executes an error workflow synchronously
func (e *Engine) executeErrorWorkflowSync(ctx context.Context, workflow Workflow, parameters map[string]interface{}, timeout time.Duration) (*WorkflowExecution, error) {
	execCtx := ctx
	if timeout > 0 {
		var cancel context.CancelFunc
		execCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	execution, err := e.ExecuteWorkflow(execCtx, workflow, parameters)
	if err != nil {
		return nil, err
	}

	// Block until the workflow goroutine signals completion or the context expires.
	select {
	case <-execution.Done:
		return execution, nil
	case <-execCtx.Done():
		if execution.Cancel != nil {
			execution.Cancel()
		}
		return execution, execCtx.Err()
	}
}

// executeErrorWorkflowAsync executes an error workflow asynchronously
func (e *Engine) executeErrorWorkflowAsync(ctx context.Context, workflow Workflow, parameters map[string]interface{}, timeout time.Duration) (*WorkflowExecution, error) {
	// Create context with timeout if specified. Its cancel is released when the
	// execution finishes — a deferred cancel would stop the asynchronous error
	// workflow as soon as this function returned.
	releaseBranch, err := e.holdBranches(ctx, Step{Name: workflow.Name, Type: StepTypeErrorWorkflow}, 1)
	if err != nil {
		return nil, err
	}
	execCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		execCtx, cancel = context.WithTimeout(ctx, timeout)
	}

	// Execute the error workflow asynchronously
	execution, err := e.ExecuteWorkflow(execCtx, workflow, parameters)
	if err != nil {
		releaseBranch()
		if cancel != nil {
			cancel()
		}
		return nil, err
	}
	releaseWhenDone(execution, releaseBranch)
	if cancel != nil {
		go func() {
			<-execution.Done
			cancel()
		}()
	}

	// Return immediately for async execution
	return execution, nil
}

// executeCompositeStep executes a workflow composition step
func (e *Engine) executeCompositeStep(ctx context.Context, step Step, execution *WorkflowExecution) error {
	if step.Composite == nil {
		return fmt.Errorf("step %s: composite configuration is required", step.Name)
	}

	config := step.Composite

	if len(config.Components) == 0 {
		return fmt.Errorf("step %s: at least one component must be specified", step.Name)
	}

	e.logger.Info("Starting workflow composition", "step", step.Name, "components", len(config.Components), "strategy", config.Strategy)

	// Create context with timeout if specified
	compCtx := ctx
	if config.Timeout > 0 {
		var cancel context.CancelFunc
		compCtx, cancel = context.WithTimeout(ctx, config.Timeout)
		defer cancel()
	}

	// Execute components based on strategy
	var err error
	switch config.Strategy {
	case CompositionStrategySequential:
		err = e.executeComponentsSequential(compCtx, config, execution, step.Name)
	case CompositionStrategyParallel:
		err = e.executeComponentsParallel(compCtx, config, execution, step.Name)
	case CompositionStrategyDependency:
		err = e.executeComponentsDependency(compCtx, config, execution, step.Name)
	case CompositionStrategyPipeline:
		err = e.executeComponentsPipeline(compCtx, config, execution, step.Name)
	case CompositionStrategyConditional:
		err = e.executeComponentsConditional(compCtx, config, execution, step.Name)
	default:
		err = fmt.Errorf("unsupported composition strategy: %s", config.Strategy)
	}

	if err != nil {
		return fmt.Errorf("step %s: composition failed: %w", step.Name, err)
	}

	e.logger.Info("Workflow composition completed", "step", step.Name)
	return nil
}

// executeComponentsSequential executes components one by one
func (e *Engine) executeComponentsSequential(ctx context.Context, config *CompositeConfig, execution *WorkflowExecution, stepName string) error {
	for i, component := range config.Components {
		e.logger.Info("Executing component sequentially", "component", component.Name, "index", i)

		err := e.executeComponent(ctx, component, execution, stepName)
		if err != nil {
			return e.handleComponentFailure(err, component, config.FailurePolicy)
		}
	}
	return nil
}

// executeComponentsParallel executes all components in parallel
func (e *Engine) executeComponentsParallel(ctx context.Context, config *CompositeConfig, execution *WorkflowExecution, stepName string) error {
	// Create semaphore for concurrency control if specified
	var semaphore chan struct{}
	if config.MaxConcurrency > 0 {
		semaphore = make(chan struct{}, config.MaxConcurrency)
		for i := 0; i < config.MaxConcurrency; i++ {
			semaphore <- struct{}{}
		}
	}

	// Channel to collect errors
	errorsChan := make(chan error, len(config.Components))
	var wg sync.WaitGroup

	// Execute components in parallel
	for _, component := range config.Components {
		wg.Add(1)
		go func(comp WorkflowComponent) {
			defer wg.Done()

			// Acquire semaphore if concurrency is limited
			if semaphore != nil {
				select {
				case <-semaphore:
				case <-ctx.Done():
					errorsChan <- ctx.Err()
					return
				}
				defer func() { semaphore <- struct{}{} }()
			}

			err := e.executeComponent(ctx, comp, execution, stepName)
			if err != nil {
				errorsChan <- e.handleComponentFailure(err, comp, config.FailurePolicy)
			} else {
				errorsChan <- nil
			}
		}(component)
	}

	// Wait for all components to complete
	go func() {
		wg.Wait()
		close(errorsChan)
	}()

	// Collect errors
	var errors []error
	for err := range errorsChan {
		if err != nil {
			errors = append(errors, err)
		}
	}

	if len(errors) > 0 {
		return errors[0] // Return first error
	}

	return nil
}

// executeComponentsDependency executes components based on their DependsOn fields.
// It builds a DAG, detects cycles before any component runs, then executes
// independent components in parallel using topological-order scheduling.
func (e *Engine) executeComponentsDependency(ctx context.Context, config *CompositeConfig, execution *WorkflowExecution, stepName string) error {
	adjList, inDegree, err := buildDependencyGraph(config.Components)
	if err != nil {
		return err
	}
	if err := detectDependencyCycle(config.Components, adjList); err != nil {
		return err
	}
	return e.executeTopological(ctx, config, execution, stepName, adjList, inDegree)
}

// executeComponentsPipeline executes components sequentially in declaration order,
// threading each component's output into the next via DataFlow mappings.
func (e *Engine) executeComponentsPipeline(ctx context.Context, config *CompositeConfig, execution *WorkflowExecution, stepName string) error {
	if len(config.Components) == 0 {
		return nil
	}

	for i, component := range config.Components {
		e.logger.Info("Executing pipeline component", "component", component.Name, "index", i)

		err := e.executeComponent(ctx, component, execution, stepName)
		if err != nil {
			return e.handleComponentFailure(err, component, config.FailurePolicy)
		}

		e.applyDataFlowMappings(config.DataFlow, component.Name, execution)
	}
	return nil
}

// applyDataFlowMappings copies variables from the completed component's outputs into
// the execution context so the next pipeline component can pick them up as inputs.
// Missing source variables are logged as warnings and skipped (non-fatal).
func (e *Engine) applyDataFlowMappings(dataFlow []DataFlowMapping, fromComponent string, execution *WorkflowExecution) {
	for _, mapping := range dataFlow {
		if mapping.FromComponent != fromComponent {
			continue
		}
		value, exists := execution.GetVariable(mapping.FromVariable)
		if !exists {
			e.logger.Warn("DataFlow mapping source variable not found",
				"from_component", mapping.FromComponent,
				"from_variable", mapping.FromVariable,
				"to_component", mapping.ToComponent,
				"to_variable", mapping.ToVariable)
			continue
		}
		execution.SetVariable(mapping.ToVariable, value)
	}
}

// executeComponentsConditional executes components based on conditions
func (e *Engine) executeComponentsConditional(ctx context.Context, config *CompositeConfig, execution *WorkflowExecution, stepName string) error {
	for _, component := range config.Components {
		// Design decision: composite conditional execution skips components whose Condition field is set;
		// full expression evaluation is deferred to a future workflow expression engine.
		if component.Condition != nil {
			e.logger.Info("Skipping component due to condition", "component", component.Name)
			continue
		}

		err := e.executeComponent(ctx, component, execution, stepName)
		if err != nil {
			return e.handleComponentFailure(err, component, config.FailurePolicy)
		}
	}
	return nil
}

// executeComponent executes a single workflow component
func (e *Engine) executeComponent(ctx context.Context, component WorkflowComponent, execution *WorkflowExecution, stepName string) error {
	// Load the component workflow
	var workflow Workflow
	var err error

	switch {
	case component.WorkflowPath != "":
		return fmt.Errorf("component %s: %w", component.Name, ErrFilesystemWorkflowReference)
	case component.WorkflowName != "":
		workflow, ctx, err = e.loadWorkflowByName(ctx, execution, component.WorkflowName)
	default:
		return fmt.Errorf("component %s: workflow_name must be specified", component.Name)
	}

	if err != nil {
		return fmt.Errorf("component %s: failed to load workflow: %w", component.Name, err)
	}

	// Create parameters for the component
	parameters := make(map[string]interface{})

	// Add direct parameters
	for key, value := range component.Parameters {
		parameters[key] = value
	}

	// Add parameter mappings
	if err := applyParameterMappings(workflow, component.ParameterMappings, execution, parameters, nil); err != nil {
		return fmt.Errorf("component %s: %w", component.Name, err)
	}

	// Create context with timeout if specified
	compCtx := ctx
	if component.Timeout > 0 {
		var cancel context.CancelFunc
		compCtx, cancel = context.WithTimeout(ctx, component.Timeout)
		defer cancel()
	}

	// Execute the component workflow
	var componentExecution *WorkflowExecution
	if component.Async {
		componentExecution, err = e.executeComponentAsync(compCtx, workflow, parameters)
	} else {
		componentExecution, err = e.executeComponentSync(compCtx, workflow, parameters)
	}

	if err != nil {
		return fmt.Errorf("component %s: execution failed: %w", component.Name, err)
	}

	storeComponentOutputs(execution, component, componentExecution, stepName)
	return nil
}

// storeComponentOutputs maps a finished component's variables back into the parent and
// stores its step results as a run variable. Run variables are served by execution reads,
// so the step results are the scrubbed copies (no stack frames, no variable snapshots).
func storeComponentOutputs(execution *WorkflowExecution, component WorkflowComponent, componentExecution *WorkflowExecution, stepName string) {
	for compVar, targetVar := range component.OutputMappings {
		if value, exists := componentExecution.GetVariable(compVar); exists {
			execution.SetVariable(targetVar, value)
		}
	}
	execution.SetVariable(stepName+"_component_"+component.Name+"_result", scrubStepResults(componentExecution.GetStepResults()))
}

// executeComponentSync executes a component workflow synchronously
func (e *Engine) executeComponentSync(ctx context.Context, workflow Workflow, parameters map[string]interface{}) (*WorkflowExecution, error) {
	execution, err := e.ExecuteWorkflow(ctx, workflow, parameters)
	if err != nil {
		return nil, err
	}

	// Block until the workflow goroutine signals completion or the context expires.
	select {
	case <-execution.Done:
		return execution, nil
	case <-ctx.Done():
		return execution, ctx.Err()
	}
}

// executeComponentAsync executes a component workflow asynchronously
func (e *Engine) executeComponentAsync(ctx context.Context, workflow Workflow, parameters map[string]interface{}) (*WorkflowExecution, error) {
	releaseBranch, err := e.holdBranches(ctx, Step{Name: workflow.Name, Type: StepTypeComposite}, 1)
	if err != nil {
		return nil, err
	}
	execution, err := e.ExecuteWorkflow(ctx, workflow, parameters)
	if err != nil {
		releaseBranch()
		return nil, err
	}
	releaseWhenDone(execution, releaseBranch)

	// Return immediately for async execution
	return execution, nil
}

// handleComponentFailure handles component execution failures based on failure policy
func (e *Engine) handleComponentFailure(err error, component WorkflowComponent, policy CompositeFailurePolicy) error {
	switch policy {
	case CompositeFailurePolicyFail:
		return err
	case CompositeFailurePolicySkip:
		e.logger.Warn("Skipping failed component", "component", component.Name, "error", err.Error())
		return nil
	case CompositeFailurePolicyRetry:
		e.logger.Warn("Component retry not fully implemented", "component", component.Name)
		return err
	case CompositeFailurePolicyIsolate:
		e.logger.Warn("Component isolation not fully implemented", "component", component.Name)
		return nil
	default:
		return err
	}
}

// buildDependencyGraph returns an adjacency list and in-degree slice for the given components.
// adjList[i] holds the indices of components that list component i in their DependsOn,
// meaning those components become unblocked when component i completes.
// Returns an error if any DependsOn name does not match a component in the slice.
func buildDependencyGraph(components []WorkflowComponent) (adjList [][]int, inDegree []int, err error) {
	n := len(components)
	nameToIdx := make(map[string]int, n)
	for i, c := range components {
		nameToIdx[c.Name] = i
	}

	adjList = make([][]int, n)
	inDegree = make([]int, n)

	for i, c := range components {
		for _, dep := range c.DependsOn {
			depIdx, ok := nameToIdx[dep]
			if !ok {
				return nil, nil, fmt.Errorf("component %q depends on unknown component %q", c.Name, dep)
			}
			adjList[depIdx] = append(adjList[depIdx], i)
			inDegree[i]++
		}
	}
	return adjList, inDegree, nil
}

// detectDependencyCycle runs a DFS over the dependency graph and returns an error
// describing the cycle path if one is found, or nil if the graph is acyclic.
func detectDependencyCycle(components []WorkflowComponent, adjList [][]int) error {
	n := len(components)
	// color: 0=unvisited, 1=in-progress, 2=done
	color := make([]int, n)
	path := make([]int, 0, n)

	var dfs func(u int) error
	dfs = func(u int) error {
		color[u] = 1
		path = append(path, u)
		for _, v := range adjList[u] {
			if color[v] == 1 {
				// Back edge found — locate where the cycle starts in path.
				start := 0
				for start < len(path) && path[start] != v {
					start++
				}
				parts := make([]string, 0, len(path)-start+1)
				for _, idx := range path[start:] {
					parts = append(parts, components[idx].Name)
				}
				parts = append(parts, components[v].Name)
				return fmt.Errorf("dependency cycle detected: %s", strings.Join(parts, " → "))
			}
			if color[v] == 0 {
				if err := dfs(v); err != nil {
					return err
				}
			}
		}
		path = path[:len(path)-1]
		color[u] = 2
		return nil
	}

	for i := 0; i < n; i++ {
		if color[i] == 0 {
			if err := dfs(i); err != nil {
				return err
			}
		}
	}
	return nil
}

// compResult carries the outcome of a single component execution.
type compResult struct {
	idx int
	err error
}

// topologicalRun is the scheduling state of one executeTopological call.
type topologicalRun struct {
	e         *Engine
	runCtx    context.Context
	config    *CompositeConfig
	execution *WorkflowExecution
	stepName  string
	limit     int
	ready     []int
	running   int
	results   chan compResult
}

// startReady starts ready components while fewer than limit are running.
func (t *topologicalRun) startReady() {
	for t.running < t.limit && len(t.ready) > 0 {
		i := t.ready[0]
		t.ready = t.ready[1:]
		t.running++
		go func() {
			comp := t.config.Components[i]
			err := t.e.executeComponent(t.runCtx, comp, t.execution, t.stepName)
			if err != nil {
				err = t.e.handleComponentFailure(err, comp, t.config.FailurePolicy)
			}
			t.results <- compResult{idx: i, err: err}
		}()
	}
}

// executeTopological runs components in topological order, dispatching the
// zero-in-degree components and unlocking dependents as each finishes. At most
// MaxConcurrency components run at once (every component when unset): the branches a
// grant-bound run reserved for the step (componentBranches). Components run under a
// context the first failure cancels, and the step returns only after every running
// component has finished, so nothing keeps running (or holding its branch) past it.
func (e *Engine) executeTopological(ctx context.Context, config *CompositeConfig, execution *WorkflowExecution, stepName string, adjList [][]int, inDegree []int) error {
	n := len(config.Components)
	if n == 0 {
		return nil
	}
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	t := &topologicalRun{e: e, runCtx: runCtx, config: config, execution: execution, stepName: stepName,
		limit: componentLimit(config.MaxConcurrency, n), results: make(chan compResult, n)}
	// Work on a copy so the original slice is not mutated.
	curInDegree := append([]int(nil), inDegree...)
	for i := 0; i < n; i++ {
		if curInDegree[i] == 0 {
			t.ready = append(t.ready, i)
		}
	}
	t.startReady()

	var firstErr error
	done := ctx.Done()
	for t.running > 0 {
		select {
		case res := <-t.results:
			t.running--
			if firstErr = firstError(firstErr, res.err); firstErr != nil {
				cancelRun()
			} else {
				t.unlock(adjList[res.idx], curInDegree)
			}
		case <-done:
			done = nil
			firstErr = firstError(firstErr, ctx.Err())
			cancelRun()
		}
	}
	return firstErr
}

// unlock readies the dependents whose last dependency just completed and starts them.
func (t *topologicalRun) unlock(dependents, inDegree []int) {
	for _, next := range dependents {
		inDegree[next]--
		if inDegree[next] == 0 {
			t.ready = append(t.ready, next)
		}
	}
	t.startReady()
}

// componentLimit is the number of components that may run at once.
func componentLimit(maxConcurrency, n int) int {
	if maxConcurrency > 0 && maxConcurrency < n {
		return maxConcurrency
	}
	return n
}

// executeFanInStep executes a fan-in step that collects and combines results from multiple sources
func (e *Engine) executeFanInStep(ctx context.Context, step Step, execution *WorkflowExecution) error {
	if step.FanIn == nil {
		return NewWorkflowError(
			ErrorCodeValidation,
			"fan-in configuration is required",
			step.Name,
			step.Type,
			fmt.Errorf("fan-in configuration is nil"),
		).WithVariableState(execution.GetVariables())
	}

	config := step.FanIn

	if len(config.Sources) == 0 {
		return fmt.Errorf("step %s: at least one source must be specified", step.Name)
	}

	e.logger.Info("Starting fan-in", "step", step.Name, "sources", len(config.Sources), "strategy", config.Strategy)

	// Collect data from all sources
	var sourceData []interface{}
	for _, source := range config.Sources {
		if value, exists := execution.GetVariable(source); exists && value != nil {
			sourceData = append(sourceData, value)
		}
	}

	if len(sourceData) == 0 {
		e.logger.Warn("Fan-in with no data from sources", "step", step.Name)
		execution.SetVariable(config.OutputVariable, nil)
		return nil
	}

	// Apply strategy to combine results
	var result interface{}
	var err error

	switch config.Strategy {
	case FanInStrategyMerge:
		result, err = e.fanInMerge(sourceData)
	case FanInStrategyConcat:
		result, err = e.fanInConcat(sourceData)
	case FanInStrategySum:
		result, err = e.fanInSum(sourceData)
	case FanInStrategyFirst:
		result = sourceData[0]
	case FanInStrategyLast:
		result = sourceData[len(sourceData)-1]
	case FanInStrategyCustom:
		result, err = e.fanInCustom(sourceData, config.Transform)
	default:
		err = fmt.Errorf("unsupported fan-in strategy: %s", config.Strategy)
	}

	if err != nil {
		return fmt.Errorf("step %s: fan-in failed: %w", step.Name, err)
	}

	// Apply filter if specified
	if config.Filter != "" {
		// Design decision: fan-in filter expressions require a predicate evaluator;
		// the filter field is reserved for a future workflow expression engine.
		e.logger.Warn("Fan-in filter expression is reserved for a future expression engine", "step", step.Name, "filter", config.Filter)
	}

	// Store result
	execution.SetVariable(config.OutputVariable, result)

	e.logger.Info("Fan-in completed", "step", step.Name, "output_variable", config.OutputVariable)
	return nil
}

// fanInMerge merges all source data into a single array
func (e *Engine) fanInMerge(sourceData []interface{}) (interface{}, error) {
	var merged []interface{}
	for _, data := range sourceData {
		if slice, ok := data.([]interface{}); ok {
			merged = append(merged, slice...)
		} else {
			merged = append(merged, data)
		}
	}
	return merged, nil
}

// fanInConcat concatenates string results
func (e *Engine) fanInConcat(sourceData []interface{}) (interface{}, error) {
	var result strings.Builder
	for _, data := range sourceData {
		if str, ok := data.(string); ok {
			result.WriteString(str)
		} else {
			fmt.Fprintf(&result, "%v", data)
		}
	}
	return result.String(), nil
}

// fanInSum sums numeric results
func (e *Engine) fanInSum(sourceData []interface{}) (interface{}, error) {
	var sum float64
	for _, data := range sourceData {
		switch v := data.(type) {
		case int:
			sum += float64(v)
		case int64:
			sum += float64(v)
		case float32:
			sum += float64(v)
		case float64:
			sum += v
		default:
			return nil, fmt.Errorf("cannot sum non-numeric value: %T", data)
		}
	}
	return sum, nil
}

// fanInCustom applies a named transform expression to the collected source data.
// Supported expressions: "first", "last", "count", "join:<sep>" (e.g. "join:,").
func (e *Engine) fanInCustom(sourceData []interface{}, transform string) (interface{}, error) {
	switch {
	case transform == "first":
		if len(sourceData) > 0 {
			return sourceData[0], nil
		}
		return nil, nil
	case transform == "last":
		if len(sourceData) > 0 {
			return sourceData[len(sourceData)-1], nil
		}
		return nil, nil
	case transform == "count":
		return len(sourceData), nil
	case strings.HasPrefix(transform, "join:"):
		sep := strings.TrimPrefix(transform, "join:")
		parts := make([]string, len(sourceData))
		for i, v := range sourceData {
			parts[i] = fmt.Sprintf("%v", v)
		}
		return strings.Join(parts, sep), nil
	default:
		return nil, fmt.Errorf("unsupported custom fan-in transform expression: %q", transform)
	}
}

// releaseWhenDone calls release once execution has finished.
func releaseWhenDone(execution *WorkflowExecution, release func()) {
	go func() {
		<-execution.Done
		release()
	}()
}

// componentBranches is how many components a composite step runs at once: every
// synchronous component for the parallel and dependency strategies (MaxConcurrency at a
// time when it is set), none for the others. An asynchronous component holds its own
// branch until it ends (executeComponentAsync), so it is not counted here as well.
func componentBranches(step Step, _ *WorkflowExecution) int {
	config := step.Composite
	if config == nil || (config.Strategy != CompositionStrategyParallel && config.Strategy != CompositionStrategyDependency) {
		return 0
	}
	n := 0
	for _, c := range config.Components {
		if !c.Async {
			n++
		}
	}
	if c := config.MaxConcurrency; c > 0 && c < n {
		return c
	}
	return n
}
