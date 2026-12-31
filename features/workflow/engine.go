// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/cfgis/cfgms/features/modules"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// executionIDCounter ensures unique IDs even when time.Now().UnixNano() returns
// the same value (Windows has ~15.6ms clock granularity).
var executionIDCounter atomic.Uint64

// TransformStepExecutor executes a workflow step of type transform.
//
// Declared here rather than importing features/workflow/transform to avoid an
// import cycle: the transform package already imports features/workflow.
// Concrete callers (e.g. cmd/) pass *transform.WorkflowTransformExecutor.
type TransformStepExecutor interface {
	ExecuteTransformStep(ctx context.Context, step Step, execution *WorkflowExecution) (StepResult, error)
}

// RingHealthStepExecutor executes a workflow step of type query_ring_health.
//
// Declared here rather than importing features/workflow/nodes to avoid an
// import cycle. Concrete callers pass *nodes.RingHealthNodeExecutor.
type RingHealthStepExecutor interface {
	ExecuteRingHealthStep(ctx context.Context, step Step, execution *WorkflowExecution) (StepResult, error)
}

// SetHARoleStepExecutor executes a workflow step of type set_ha_role.
//
// Declared here rather than importing features/workflow/nodes to avoid an
// import cycle. Concrete callers (S2) pass *nodes.SetHARoleNodeExecutor.
type SetHARoleStepExecutor interface {
	ExecuteSetHARoleStep(ctx context.Context, step Step, execution *WorkflowExecution) (StepResult, error)
}

// MoveResourceToClusterStepExecutor executes a workflow step of type move_resource_to_cluster.
//
// Declared here rather than importing features/workflow/nodes to avoid an
// import cycle. Concrete callers (S3) pass *nodes.MoveResourceToClusterNodeExecutor.
type MoveResourceToClusterStepExecutor interface {
	ExecuteMoveResourceToClusterStep(ctx context.Context, step Step, execution *WorkflowExecution) (StepResult, error)
}

// ScriptStepExecutor executes a workflow step of type script.
//
// Declared here rather than importing features/workflow/nodes to avoid an import
// cycle. Concrete callers pass *nodes.ScriptStepExecutor. The engine calls it only
// for a restricted execution (execution.Restricted is non-nil).
type ScriptStepExecutor interface {
	StepExecutor
}

// ScriptApprovalState is the outcome of approving one library script version for
// a restricted run.
type ScriptApprovalState string

const (
	// ScriptApprovalApproved means the version may be queued under the run's grant.
	ScriptApprovalApproved ScriptApprovalState = "approved"
	// ScriptApprovalPending means the version awaits an approval; nothing is queued.
	ScriptApprovalPending ScriptApprovalState = "pending"
	// ScriptApprovalDenied means the version must not run; nothing is queued.
	ScriptApprovalDenied ScriptApprovalState = "denied"
)

// ScriptApprovalDecision is what a ScriptApprover returns for one library script.
// OwnerTenant, Version and ApprovalHash are the pin the queue binds the command to:
// at prepare time the queue resolves exactly that owner's version and refuses when
// the recomputed approval hash differs.
type ScriptApprovalDecision struct {
	State        ScriptApprovalState
	Reason       string
	OwnerTenant  string
	Version      string
	ApprovalHash string
}

// ScriptApprover decides whether the library script id at version may run for
// runTenant under a restricted run whose library resolution is bounded by ceiling.
// A script step fails closed without one. An error is treated as a denial.
type ScriptApprover interface {
	Approve(ctx context.Context, runTenant, ceiling, id, version string) (ScriptApprovalDecision, error)
}

// ScriptPendingRecorder is an optional extension of ScriptApprover. When the
// approver implements it, a pending decision is passed to RecordPending so the
// pending change is recorded and the owner tenant's administrators are notified
// once. Whatever it returns, the step has already failed with nothing queued.
type ScriptPendingRecorder interface {
	RecordPending(ctx context.Context, runTenant string, decision ScriptApprovalDecision) error
}

// Engine implements the WorkflowEngine interface
type Engine struct {
	moduleFactory                 ModuleLoader
	logger                        *logging.ModuleLogger
	executions                    map[string]*WorkflowExecution
	workflows                     map[string]Workflow
	workflowResolver              WorkflowResolver
	workflowVersionResolver       WorkflowVersionResolver
	composedWorkflowCheck         ComposedWorkflowCheck
	mutex                         sync.RWMutex
	httpClient                    *HTTPClient
	providerRegistry              *ProviderRegistry
	errorHandler                  ErrorHandler
	syncManager                   *SyncManager
	debugEngine                   *DebugEngineImpl
	transformExecutor             TransformStepExecutor
	ringHealthExecutor            RingHealthStepExecutor
	setHARoleExecutor             SetHARoleStepExecutor
	moveResourceToClusterExecutor MoveResourceToClusterStepExecutor
	scriptExecutor                ScriptStepExecutor
	publicationVerifier           PublicationVerifier
	scriptRunVerifier             ScriptRunVerifier
	resumeGuardFn                 ResumeGuardFunc
	endRunBinding                 func(ctx context.Context, run RestrictedRun)
	// contentPerms reads a workflow version's permission list (step_permissions.go).
	// Without one every run follows the received rule.
	contentPerms ContentPermissionLookup
	// originCheck decides before every step whether a run's origin is still live
	// (run_origin.go, Epic #6900); nil checks nothing. Guarded by mutex.
	originCheck RunOriginCheck

	// Durable execution history (engine_execution_store.go). A nil store keeps
	// executions node-local.
	executionStore business.WorkflowExecutionStore
	// runFinished is called once per execution that carries a run record, after its
	// terminal snapshot is stored (WithRunFinishedHook).
	runFinished        func(FinishedRun)
	executionRetention int
	terminalSaveWindow time.Duration
	terminalSavePause  time.Duration

	// Approval gate state (engine_approval.go). secrets holds encrypted
	// checkpoints, approvalStore the pending/decided approval records.
	secrets       secretsif.SecretStore
	approvalStore business.ApprovalStore
	approvalLease time.Duration
	// claimEndWindow is how long the end of a resumed run tries to end the claim of its
	// approval.
	claimEndWindow time.Duration
	// overdueClaims are the approvals whose steps are over on this node while the store
	// could not end their claim (endClaim). This node does not claim them again, and its
	// recovery ends them (endOverdueClaims). By approvalKey, guarded by mutex.
	overdueClaims map[string]*business.WorkflowApproval
	nodeID        string
	baseCtx       context.Context
	baseCancel    context.CancelFunc
	resuming      map[string]struct{}
	background    sync.WaitGroup
	backgroundMu  sync.Mutex // orders startBackground and Shutdown
}

// NewEngine creates a new workflow engine instance.
// secrets is the controller's central secret store; pass nil when no store is available
// (e.g. steward-side) — providers that require secrets will surface a clear error.
// transformExecutor handles StepTypeTransform steps; pass nil if transform steps are not used.
// ringHealthExecutor handles StepTypeQueryRingHealth steps; pass nil if ring-health steps are not used.
// setHARoleExecutor handles StepTypeSetHARole steps; pass nil until S2 wires the real executor.
// moveResourceToClusterExecutor handles StepTypeMoveResourceToCluster steps; pass nil until S3 wires the real executor.
// executeStep returns a clear error for any step type whose executor is nil.
// opts configure optional collaborators such as the approval store (WithApprovalStore);
// without one, approval steps fail with a clear error.
func NewEngine(moduleFactory ModuleLoader, logger logging.Logger, secrets secretsif.SecretStore, transformExecutor TransformStepExecutor, ringHealthExecutor RingHealthStepExecutor, setHARoleExecutor SetHARoleStepExecutor, moveResourceToClusterExecutor MoveResourceToClusterStepExecutor, opts ...EngineOption) *Engine {
	// Create module logger for structured workflow logging
	workflowLogger := logging.ForModule("workflow").WithField("component", "engine")

	// Create HTTP client with default configuration
	httpClient := NewHTTPClient(HTTPClientConfig{
		Timeout: 30 * time.Second,
		DefaultRetryConfig: &RetryConfig{
			MaxAttempts:       3,
			InitialDelay:      time.Second,
			MaxDelay:          30 * time.Second,
			BackoffMultiplier: 2.0,
		},
	})

	// Design decision: ProviderRegistry is retained for backwards compatibility with workflows
	// registered before the pluggable provider system; new workflows use the provider interface directly.
	providerRegistry := NewProviderRegistry(logger, secrets)

	engine := &Engine{
		moduleFactory:                 moduleFactory,
		logger:                        workflowLogger,
		executions:                    make(map[string]*WorkflowExecution),
		workflows:                     make(map[string]Workflow),
		httpClient:                    httpClient,
		providerRegistry:              providerRegistry,
		errorHandler:                  NewDefaultErrorHandler(),
		syncManager:                   NewSyncManager(),
		transformExecutor:             transformExecutor,
		ringHealthExecutor:            ringHealthExecutor,
		setHARoleExecutor:             setHARoleExecutor,
		moveResourceToClusterExecutor: moveResourceToClusterExecutor,
		secrets:                       secrets,
		approvalLease:                 defaultApprovalLease,
		claimEndWindow:                approvalStoreTimeout,
		nodeID:                        defaultApprovalNodeID(),
		resuming:                      make(map[string]struct{}),
		overdueClaims:                 make(map[string]*business.WorkflowApproval),
		executionRetention:            DefaultExecutionRetention,
		terminalSaveWindow:            terminalSaveWindow,
		terminalSavePause:             terminalSavePause,
	}
	engine.baseCtx, engine.baseCancel = context.WithCancel(context.Background())
	for _, opt := range opts {
		opt(engine)
	}

	// The controller-published M365 workflow modules are issued a Graph token
	// minted from the controller secret store; hand the factory that store. A nil
	// store leaves credentialed modules refused.
	if f, ok := moduleFactory.(*WorkflowModuleFactory); ok {
		f.useSecretStore(secrets)
		f.warnUnboundCredentials(workflowLogger)
	}

	// Initialize debug engine
	engine.debugEngine = NewDebugEngine(engine, logger)

	return engine
}

// WithHTTPClient replaces the HTTP client the engine's http, webhook and notify
// steps send through. The default client refuses private network destinations; a
// caller that passes one built with HTTPClientConfig.AllowPrivateNetworks owns that
// decision. The controller does not use it: it exists so a test can deliver to a
// server it started on the loopback address.
func WithHTTPClient(client *HTTPClient) EngineOption {
	return func(e *Engine) {
		if client != nil {
			e.httpClient = client
		}
	}
}

// WithScriptStepExecutor gives the engine the executor for StepTypeScript steps.
// Without one a workflow containing a script step fails closed with a clear error.
func WithScriptStepExecutor(executor ScriptStepExecutor) EngineOption {
	return func(e *Engine) { e.scriptExecutor = executor }
}

// PublicationVerifier re-verifies the Publication stored on vw. It is the
// composition root's wrapper of VerifyPublication: it supplies the signer account
// and set-up revocation lookups and reads the version's tenant from ctx
// (ctxkeys.TenantID). A nil error means a human published exactly this version.
type PublicationVerifier func(ctx context.Context, vw *VersionedWorkflow) error

// WithPublicationVerifier gives the engine the verifier that lets a script step
// run outside an automation grant, from a version a human published. Without one
// no unrestricted execution is ever publication-verified, so every script step
// outside a grant is refused.
func WithPublicationVerifier(verifier PublicationVerifier) EngineOption {
	return func(e *Engine) { e.publicationVerifier = verifier }
}

// ScriptRunPublication is what a ScriptRunVerifier returns for the one-step workflow
// of a library script version (BuildScriptRunWorkflow) when a person published that
// script version with a tap: the canonical content hash of the workflow it rebuilt
// from the script version, and the one binding of that script version (script id,
// version, ScriptApprovalHash in the tenant that owns it). The engine treats them
// exactly as the content hash and the script bindings of a verified Publication.
type ScriptRunPublication struct {
	ContentHash string
	Bindings    []ScriptBinding
}

// ScriptRunVerifier decides whether vw, named ScriptRunWorkflowName(script id) and
// versioned as a script version, is the one-step workflow of a script version a person
// published with a tap (Epic #6900). The one-step workflow adds nothing to the script
// version: it rebuilds the workflow from the script version held by the version's
// owner tenant (PublicationTenant), requires its canonical hash to equal vw's, and
// requires a person's tapped publish or approval of that script version, re-checked
// now. A nil error with a non-nil result means it may run. It never reads a stored
// workflow version and nothing is stored.
type ScriptRunVerifier func(ctx context.Context, vw *VersionedWorkflow) (*ScriptRunPublication, error)

// WithScriptRunVerifier gives the engine the verifier of script-run workflows
// (ScriptRunWorkflowPrefix). A workflow of that name is verified only by it, never by
// a stored Publication: without one, its script step is refused outside a grant.
func WithScriptRunVerifier(verifier ScriptRunVerifier) EngineOption {
	return func(e *Engine) { e.scriptRunVerifier = verifier }
}

// executingVersionKey keys the stored version a caller says it is running.
type executingVersionKey struct{}

// executingVersionOwnerKey keys the tenant that owns the stored version a caller
// says it is running, when that is not the execution's tenant.
type executingVersionOwnerKey struct{}

// boundCallKey marks the start of a called version that carries a publication
// (withBoundCall): the version its caller's verified Publication binds, or a published
// latest version a person's run of an unpublished version calls (loadWorkflowByName).
// The started version must verify, or the start is refused.
type boundCallKey struct{}

// publicationTenantKey keys the tenant a PublicationVerifier verifies the
// Publication in, set by the engine for the verifier call only.
type publicationTenantKey struct{}

// WithExecutingVersion returns a context naming vw, the stored version the caller
// is about to run with ExecuteWorkflow. The engine verifies vw's Publication at
// start and, only when it verifies, lets the run's script steps queue outside an
// automation grant. A caller that runs a workflow it did not load as a stored
// version (the registration approval hook, approval resume, an unpublished nested run
// resolved at the latest version of its name) names none, and its script steps are
// refused; a nested run of a published version (called at the version its caller's
// verified Publication binds, or a published version a person's unpublished run calls
// at its latest version) is named by the engine (withBoundCall).
func WithExecutingVersion(ctx context.Context, vw *VersionedWorkflow) context.Context {
	if vw == nil {
		return ctx
	}
	return context.WithValue(ctx, executingVersionKey{}, vw)
}

// WithExecutingVersionOwnedBy is WithExecutingVersion for a version stored in
// ownerTenant, which may be an ancestor of the tenant the execution runs in. A
// Publication binds the tenant that owns the version, so the engine verifies it in
// ownerTenant (PublicationTenant). An empty ownerTenant is WithExecutingVersion.
func WithExecutingVersionOwnedBy(ctx context.Context, vw *VersionedWorkflow, ownerTenant string) context.Context {
	if vw == nil {
		return ctx
	}
	ctx = WithExecutingVersion(ctx, vw)
	if ownerTenant == "" {
		return ctx
	}
	return context.WithValue(ctx, executingVersionOwnerKey{}, ownerTenant)
}

// PublicationTenant is the tenant a PublicationVerifier verifies in: the owner tenant
// the caller named with WithExecutingVersionOwnedBy, or else the execution's tenant
// (ctxkeys.TenantID).
func PublicationTenant(ctx context.Context) string {
	if owner, _ := ctx.Value(publicationTenantKey{}).(string); owner != "" {
		return owner
	}
	tenantID, _ := ctx.Value(ctxkeys.TenantID).(string)
	return tenantID
}

// withBoundCall returns ctx naming vw, held by ownerTenant, as a published version a run
// calls (at the version its verified Publication binds, or a published version a
// person's unpublished run calls at its latest version, composedStart): the engine
// starts it as that stored version (WithExecutingVersionOwnedBy), and refuses the start
// unless its own Publication verifies.
func withBoundCall(ctx context.Context, vw *VersionedWorkflow, ownerTenant string) context.Context {
	return context.WithValue(WithExecutingVersionOwnedBy(ctx, vw, ownerTenant), boundCallKey{}, true)
}

// startVersion is the stored version a start names (WithExecutingVersionOwnedBy), the
// tenant that owns it, and whether it is a bound call (withBoundCall).
type startVersion struct {
	vw        *VersionedWorkflow
	owner     string
	boundCall bool
}

// takeExecutingVersion returns the version ctx names, its owner tenant and whether it
// is a bound call, and a context that names none of them. ExecuteWorkflow hands that
// context to the execution, so a nested run (workflow, error_workflow, composite
// component) never inherits the parent's Publication.
func takeExecutingVersion(ctx context.Context) (startVersion, context.Context) {
	sv := startVersion{}
	sv.vw, _ = ctx.Value(executingVersionKey{}).(*VersionedWorkflow)
	sv.owner, _ = ctx.Value(executingVersionOwnerKey{}).(string)
	sv.boundCall, _ = ctx.Value(boundCallKey{}).(bool)
	if sv.vw == nil && sv.owner == "" && !sv.boundCall {
		return sv, ctx
	}
	ctx = context.WithValue(ctx, executingVersionKey{}, (*VersionedWorkflow)(nil))
	ctx = context.WithValue(ctx, boundCallKey{}, false)
	return sv, context.WithValue(ctx, executingVersionOwnerKey{}, "")
}

// ErrScriptStepNotRestricted is returned when a script step would run in an
// execution that is neither a restricted automation execution nor a run of a
// workflow version a human published.
var ErrScriptStepNotRestricted = errors.New("script steps run only in restricted automation executions or from a workflow version a human published")

// ExecuteWorkflow starts execution of a workflow. It is the unrestricted path (a
// human run, a trigger, a composed workflow). A script step runs here only when
// the caller named the stored version it runs (WithExecutingVersion) and that
// version's Publication verifies; otherwise a workflow that contains a script
// step is refused, because running library scripts from it would bypass the run
// grant and the script-approval gate.
func (e *Engine) ExecuteWorkflow(ctx context.Context, workflow Workflow, variables map[string]interface{}) (*WorkflowExecution, error) {
	return e.startWorkflow(ctx, workflow, variables, nil, RestrictedOptions{})
}

// ExecuteRestrictedWorkflow starts a workflow as a grant-bound execution bound to
// run. What it may do is its content's permission list plus the script basic set, as
// for any other trigger; the binding adds the guard, ceiling, bounds and script
// approver. A script step of the run's own workflow queues library scripts under the
// run's guard reference and the run tenant (the tenant in ctx). It refuses a run
// without a run id, grant id or authenticated tenant.
func (e *Engine) ExecuteRestrictedWorkflow(ctx context.Context, workflow Workflow, variables map[string]interface{}, run RestrictedRun) (*WorkflowExecution, error) {
	return e.ExecuteRestrictedWorkflowWithOptions(ctx, workflow, variables, run, RestrictedOptions{})
}

// ExecuteRestrictedWorkflowWithOptions is ExecuteRestrictedWorkflow with the
// run's bounds and run guard. Every grant-bound run is bounded: a bound left unset
// in opts takes its default. The guard, when set, runs before every step.
func (e *Engine) ExecuteRestrictedWorkflowWithOptions(ctx context.Context, workflow Workflow, variables map[string]interface{}, run RestrictedRun, opts RestrictedOptions) (*WorkflowExecution, error) {
	if run.RunID == "" || run.GrantID == "" {
		return nil, errors.New("restricted execution needs a run id and a grant id")
	}
	if tenantID, _ := ctx.Value(ctxkeys.TenantID).(string); tenantID == "" {
		return nil, errors.New("restricted execution needs an authenticated tenant")
	}
	return e.startWorkflow(ctx, workflow, variables, &run, opts)
}

// maxScriptWalkDepth bounds the walk for a script step. A tree nested deeper than
// this is treated as containing one, so a hostile definition cannot hide a script
// step below the bound.
const maxScriptWalkDepth = 64

// containsScriptStep reports whether steps, or any step nested inside them, is a
// script step: every child, try, catch and finally block, switch case, retry
// fallback and fan-out worker template.
func containsScriptStep(steps []Step) bool {
	return containsScriptStepAt(steps, 0)
}

func containsScriptStepAt(steps []Step, depth int) bool {
	if len(steps) > 0 && depth > maxScriptWalkDepth {
		return true
	}
	for _, step := range steps {
		if step.Type == StepTypeScript || containsScriptStepAt(scriptCarrierSteps(step), depth+1) {
			return true
		}
	}
	return false
}

// scriptCarrierSteps returns every step that can run as part of step: the
// directly nested steps and the fan-out worker template.
func scriptCarrierSteps(step Step) []Step {
	nested := nestedSteps(step)
	if step.FanOut != nil {
		nested = append(nested, step.FanOut.WorkerTemplate)
	}
	return nested
}

// nestedSteps returns every step directly nested in step: its child steps, the
// try, catch and finally blocks, the switch cases and default, and the fallback.
func nestedSteps(step Step) []Step {
	nested := append([]Step(nil), step.Steps...)
	if t := step.Try; t != nil {
		nested = append(nested, t.Try...)
		nested = append(nested, t.Finally...)
		for _, c := range t.Catch {
			nested = append(nested, c.Steps...)
		}
	}
	if sw := step.Switch; sw != nil {
		nested = append(nested, sw.Default...)
		for _, c := range sw.Cases {
			nested = append(nested, c.Steps...)
		}
	}
	if eh := step.ErrorHandling; eh != nil && eh.FallbackStep != nil {
		nested = append(nested, *eh.FallbackStep)
	}
	return nested
}

// verifiedContent is what a start's verification established: the script bindings of
// the verified Publication (or of the script version a script-run workflow is built
// from), its workflow bindings, and the canonical content hash and version of the
// version that runs.
type verifiedContent struct {
	scripts     []ScriptBinding
	workflows   []WorkflowBinding
	contentHash string
	version     string
}

// verifyExecutingVersion returns what verified when workflow is the run of a version
// whose publication verifies right now, else nil. It is asked only when the start needs
// it (needsVerification): an unrestricted start of a workflow that contains a script
// step, and a start of a published version that calls other workflows or is itself a
// bound call. Nothing is cached: a passkey removed during a run does not stop that run, but the next start is
// refused. It is nil when the caller named no version, the workflow is not the named
// version's definition, or the verifier refuses. owner is the tenant that holds the
// version when it is not the execution's tenant; the verifier reads it through
// PublicationTenant. A version named ScriptRunWorkflowName(...) is verified only by the
// script-run verifier (verifyScriptRun); every other version by its stored Publication.
func (e *Engine) verifyExecutingVersion(ctx context.Context, workflow Workflow, vw *VersionedWorkflow, owner string) *verifiedContent {
	// The Publication covers the stored version, so it speaks for this run only if
	// the run is that version's definition.
	if vw == nil || vw.Name != workflow.Name || !reflect.DeepEqual(vw.Steps, workflow.Steps) {
		return nil
	}
	verifyCtx := ctx
	if owner != "" {
		verifyCtx = context.WithValue(ctx, publicationTenantKey{}, owner)
	}
	if strings.HasPrefix(vw.Name, ScriptRunWorkflowPrefix) {
		return e.verifyScriptRun(ctx, verifyCtx, workflow, vw)
	}
	if e.publicationVerifier == nil {
		return nil
	}
	if err := e.publicationVerifier(verifyCtx, vw); err != nil {
		e.logPublicationRefused(ctx, workflow.Name, err)
		return nil
	}
	v := &verifiedContent{version: vw.SemanticVersion.String()}
	if vw.Publication != nil {
		v.scripts = slices.Clone(vw.Publication.ScriptBindings)
		v.workflows = slices.Clone(vw.Publication.WorkflowBindings)
	}
	if h, err := CanonicalWorkflowHash(vw); err == nil {
		v.contentHash = h
	} else {
		v.version = ""
	}
	return v
}

// verifyScriptRun verifies the one-step workflow of a library script version through
// the script-run verifier: the version adds nothing to the script version, so its
// publication is the person's tapped publish or approval of the script version. The
// run's inputs must be the version's too (they are what the step reads), and the
// verifier's content hash must be vw's own.
func (e *Engine) verifyScriptRun(ctx, verifyCtx context.Context, workflow Workflow, vw *VersionedWorkflow) *verifiedContent {
	if e.scriptRunVerifier == nil || !reflect.DeepEqual(vw.Inputs, workflow.Inputs) {
		return nil
	}
	pub, err := e.scriptRunVerifier(verifyCtx, vw)
	if err == nil && pub == nil {
		err = errors.New("the script-run verifier returned no publication")
	}
	if err != nil {
		e.logPublicationRefused(ctx, workflow.Name, err)
		return nil
	}
	hash, err := CanonicalWorkflowHash(vw)
	if err != nil || hash != pub.ContentHash {
		e.logPublicationRefused(ctx, workflow.Name, errors.New("the workflow is not the one-step workflow of the script version"))
		return nil
	}
	return &verifiedContent{scripts: slices.Clone(pub.Bindings), contentHash: hash, version: vw.SemanticVersion.String()}
}

// publishedScripts are the bindings that verified; nil for no verification.
func (v *verifiedContent) publishedScripts() []ScriptBinding {
	if v == nil {
		return nil
	}
	return v.scripts
}

// workflowBindings are the workflow bindings that verified; nil for no verification.
func (v *verifiedContent) workflowBindings() []WorkflowBinding {
	if v == nil {
		return nil
	}
	return v.workflows
}

// publishedContentHash is the content hash that verified; "" for no verification.
func (v *verifiedContent) publishedContentHash() string {
	if v == nil {
		return ""
	}
	return v.contentHash
}

// publishedVersion is the version that verified; "" for no verification.
func (v *verifiedContent) publishedVersion() string {
	if v == nil {
		return ""
	}
	return v.version
}

// logPublicationRefused logs a start whose publication did not verify.
func (e *Engine) logPublicationRefused(ctx context.Context, name string, err error) {
	e.logger.WarnCtx(ctx, "Workflow publication did not verify",
		"operation", "workflow_publication_verify",
		"workflow", logging.SanitizeLogValue(name),
		"error", logging.SanitizeLogValue(err.Error()))
}

// needsVerification reports whether a start of workflow as the named version sv must
// verify sv's Publication: every bound call (a called version runs only while its own
// Publication verifies, whether or not a ComposedWorkflowCheck is wired), an
// unrestricted start of a workflow with a script step (its script steps run only from a
// verified Publication), and a start of a published version that calls other workflows
// (its calls run at the versions its verified Publication binds).
func needsVerification(workflow Workflow, sv startVersion, restricted *RestrictedRun, scripts bool) bool {
	switch {
	case sv.vw == nil:
		return false
	case sv.boundCall, restricted == nil && scripts:
		return true
	case sv.vw.Publication == nil:
		return false
	}
	return callsWorkflows(workflow)
}

// callsWorkflows reports whether workflow calls another workflow
// (ContainsWorkflowReference); a definition that cannot be inspected counts as calling.
func callsWorkflows(workflow Workflow) bool {
	found, err := ContainsWorkflowReference(workflow)
	return err != nil || found
}

// admitWorkflow runs the checks a workflow must pass before an execution starts and
// returns what verified (nil when no publication was verified) and its resolved
// inputs. sv is the stored version the caller named and the tenant that owns it.
func (e *Engine) admitWorkflow(ctx context.Context, workflow Workflow, variables map[string]interface{}, restricted *RestrictedRun, inherited bool, sv startVersion) (*verifiedContent, map[string]interface{}, error) {
	verified, err := e.admitContent(ctx, workflow, restricted, inherited, sv)
	if err != nil {
		return nil, nil, err
	}
	resolvedInputs, err := admitRunInputs(workflow, variables)
	if err != nil {
		return nil, nil, err
	}
	return verified, resolvedInputs, nil
}

// admitContent checks what the workflow may run as and returns what verified (nil when
// no publication was verified). A script step runs only in a restricted execution or
// from a version a human published: refuse before anything starts so nothing is queued;
// executeScriptStep checks again for steps reached through a path this walk cannot see.
// A bound call runs only while its own Publication verifies, and a published version
// that calls other workflows runs only while its Publication verifies here, at
// admission, whatever the controller's start check found before: otherwise its calls
// would run at their latest versions (ErrCallingVersionNotVerified, fail closed).
func (e *Engine) admitContent(ctx context.Context, workflow Workflow, restricted *RestrictedRun, inherited bool, sv startVersion) (*verifiedContent, error) {
	scripts := containsScriptStep(workflow.Steps)
	if scripts && inherited {
		// A run a grant-bound run starts keeps the grant's script rules: its own
		// Publication (a bound call's) never stands in for the grant's approver, so
		// its script steps are refused, as a fan-out worker's are.
		return nil, ErrScriptStepNotRestricted
	}
	if !needsVerification(workflow, sv, restricted, scripts) {
		return nil, unverifiedRefusal(scripts, restricted)
	}
	if verified := e.verifyExecutingVersion(ctx, workflow, sv.vw, sv.owner); verified != nil {
		return verified, nil
	}
	return nil, e.notVerifiedRefusal(ctx, workflow, sv, restricted, scripts)
}

// unverifiedRefusal refuses a start that verified nothing when it has a script step
// outside a restricted run.
func unverifiedRefusal(scripts bool, restricted *RestrictedRun) error {
	if scripts && restricted == nil {
		return ErrScriptStepNotRestricted
	}
	return nil
}

// notVerifiedRefusal refuses a start whose Publication had to verify and did not.
func (e *Engine) notVerifiedRefusal(ctx context.Context, workflow Workflow, sv startVersion, restricted *RestrictedRun, scripts bool) error {
	switch {
	case sv.boundCall:
		// A called workflow runs at the version its caller's Publication binds only
		// while that version's own Publication verifies.
		return e.refuseCalledVersion(ctx, workflow.Name,
			fmt.Errorf("workflow '%s' version %s: %w", workflow.Name, sv.vw.SemanticVersion.String(), ErrCalledWorkflowNotVerified))
	case sv.vw != nil && sv.vw.Publication != nil && callsWorkflows(workflow):
		// A published version calls other workflows only at the versions its verified
		// Publication binds: it never falls back to their latest versions, whatever
		// made the verification fail (fail closed).
		return ErrCallingVersionNotVerified
	}
	return unverifiedRefusal(scripts, restricted)
}

// refuseCalledVersion logs, sanitized, why a call of a workflow at the version its
// caller's Publication binds is refused, and returns the refusal whose text names none
// of it (msgCalledVersionRefused).
func (e *Engine) refuseCalledVersion(ctx context.Context, name string, cause error) error {
	e.logger.WarnCtx(ctx, "Called workflow refused: it did not pass its version check",
		"operation", "workflow_bound_call",
		"workflow", logging.SanitizeLogValue(name),
		"error", logging.SanitizeLogValue(cause.Error()))
	return &calledVersionRefusal{cause: cause}
}

// admitRunInputs enforces the workflow's declared inputs. This is the single
// enforcement point: triggers and sub-workflow calls reach here without the HTTP
// handler. A violating run never starts; a failed execution carrying the error is
// recorded and returned alongside the *InputsError. A script step that reads run
// inputs (a script's one-step workflow) takes literal values only, and only for the
// parameters its script version declares.
func admitRunInputs(workflow Workflow, variables map[string]interface{}) (map[string]interface{}, error) {
	resolvedInputs, err := workflow.ResolveInputs(variables)
	if err != nil {
		return nil, err
	}
	if err = CheckRunInputs(workflow, resolvedInputs); err != nil {
		return nil, err
	}
	return resolvedInputs, nil
}

// recordBoundVersion names, on the run record of a nested run of a called version that
// carries a publication (withBoundCall) and names no version, that version: the version
// its caller's Publication binds, or the published latest version a person's run of an
// unpublished version calls.
func recordBoundVersion(sv startVersion, record *RunRecord) {
	if sv.boundCall && record != nil && record.Version == "" {
		record.Version = sv.vw.SemanticVersion.String()
	}
}

// publishedContent is what an execution takes its script bindings from: only an
// unrestricted run takes them from its Publication; a grant-bound run keeps the
// grant's script path and only its calls are bound.
func publishedContent(verified *verifiedContent, restricted *RestrictedRun) *verifiedContent {
	if restricted != nil {
		return nil
	}
	return verified
}

func (e *Engine) startWorkflow(ctx context.Context, workflow Workflow, variables map[string]interface{}, restricted *RestrictedRun, opts RestrictedOptions) (*WorkflowExecution, error) {
	// The version the caller named is for this execution only: take it out of the
	// context the execution runs under, so a nested run never inherits it.
	sv, ctx := takeExecutingVersion(ctx)
	permsVersion, ctx := takePermissionVersion(ctx)

	// A run a grant-bound run starts is bound to the same grant: it shares the
	// parent's bounds and guard (already in ctx) and never becomes an unbound run.
	inherited := false
	if restricted == nil {
		if parent := inheritedGrantBinding(ctx); parent != nil {
			restricted, inherited = parent, true
		}
	}

	// Resolve the caller's authenticated tenant from the canonical context key —
	// never from logging.ExtractTenantFromContext, a logging-only accessor never
	// meant to gate authorization decisions (Issue #4326) — and inject it into
	// the execution so step executors can authorize tenant-scoped actions
	// against it instead of trusting workflow-author-controlled data
	// (execution.Variables / step.Config) (Issue #4338).
	tenantID, _ := ctx.Value(ctxkeys.TenantID).(string)

	// The run record the caller named is this execution's; the nested runs it
	// starts inherit it without the version.
	record, ctx := takeRunRecord(ctx, tenantID)

	// The Publication is verified in the owner the caller named for the version, and
	// the definition is read from the record's owner: one value, or no start.
	err := checkVersionOwner(tenantID, sv.vw, sv.owner, record)
	var verified *verifiedContent
	var grant *stepGrant
	if err == nil {
		verified, variables, err = e.admitWorkflow(ctx, workflow, variables, restricted, inherited, sv)
	}
	if err == nil {
		grant, err = e.admitStepPermissions(ctx, workflow, sv.vw, sv.owner, permsVersion, tenantID)
	}
	if err != nil {
		return e.recordRejectedExecution(ctx, workflow, err, record), err
	}
	recordBoundVersion(sv, record)
	published := publishedContent(verified, restricted)

	// Clone steps before assigning IDs so each execution has its own private
	// copy of the Step structs. Without this, concurrent calls share the same
	// underlying array and the ID assignment races with goroutines launched for
	// earlier executions of the same workflow.
	workflow.Steps = CloneSteps(workflow.Steps)
	AssignStepIDs(workflow.Steps)

	executionID := generateExecutionID()

	// Create execution context with timeout if specified
	var execCtx context.Context
	var cancel context.CancelFunc
	if workflow.Timeout > 0 {
		execCtx, cancel = context.WithTimeout(ctx, workflow.Timeout)
	} else {
		execCtx, cancel = context.WithCancel(ctx)
	}
	execCtx = withNestedRunRecord(withComposedWorkflowBudget(execCtx), record)

	// A restricted run carries its bounds and guard in its context, so every step
	// reaches them. The wall-time timer starts here and stops with the run.
	execCtx, releaseRestricted, guarded := bindGrantRun(execCtx, cancel, restricted, inherited, opts, RestrictedBudget{})
	// Every step first checks that the run's origin is still live (Epic #6900).
	execCtx = e.withOriginGate(execCtx, cancel, record, tenantID, guarded)

	// Merge workflow variables with provided variables
	mergedVars := make(map[string]interface{})
	for k, v := range workflow.Variables {
		mergedVars[k] = v
	}
	for k, v := range variables {
		mergedVars[k] = v
	}

	execution := &WorkflowExecution{
		ID:                   executionID,
		WorkflowName:         workflow.Name,
		TenantID:             tenantID,
		Restricted:           restricted,
		noScripts:            inherited,
		PublicationVerified:  published != nil,
		PublishedScripts:     published.publishedScripts(),
		PublishedContentHash: published.publishedContentHash(),
		PublishedVersion:     published.publishedVersion(),
		callsBound:           verified != nil,
		boundCalls:           verified.workflowBindings(),
		RunInputs:            RunInputSnapshot(workflow, variables),
		stepPerms:            grant,
		Record:               record,
		Status:               StatusPending,
		StartTime:            time.Now(),
		StepResults:          make(map[string]StepResult),
		Variables:            mergedVars,
		Context:              execCtx,
		Cancel:               cancel,
		Done:                 make(chan struct{}),
	}

	e.mutex.Lock()
	e.executions[executionID] = execution
	e.mutex.Unlock()
	e.launch(execution, workflow, releaseRestricted)

	return execution, nil
}

// launch stores a new execution and runs its steps in the background; release ends what
// holds the bounds of a restricted run. Shutdown cancels the run and waits for it and for
// its store writes. Once Shutdown has begun nothing is started: the execution ends as
// cancelled, as a run that a shutdown cuts short, and is stored only in that state. The
// caller makes that one write, so it can come after Shutdown has returned.
func (e *Engine) launch(execution *WorkflowExecution, workflow Workflow, release func()) {
	logger := e.logger.WithTenant(execution.TenantID)
	if !e.startBackground() {
		execution.Finish(StatusCancelled, time.Now(), "", nil)
		execution.Cancel()
		release()
		e.persistExecution(execution)
		close(execution.Done)
		logger.InfoCtx(execution.Context, "Workflow execution not started: the engine is shut down",
			"operation", "workflow_execute",
			"execution_id", execution.ID)
		return
	}
	defer e.background.Done()
	e.persistExecution(execution)

	logger.InfoCtx(execution.Context, "Starting workflow execution",
		"operation", "workflow_execute",
		"execution_id", execution.ID,
		"workflow", workflow.Name,
		"step_count", len(workflow.Steps))

	stop := context.AfterFunc(e.baseCtx, execution.Cancel)
	e.background.Go(func() {
		defer stop()
		defer release()
		e.executeWorkflowAsync(execution, workflow)
	})
}

// executeWorkflowAsync executes the workflow asynchronously
func (e *Engine) executeWorkflowAsync(execution *WorkflowExecution, workflow Workflow) {
	e.runWorkflowSteps(execution, workflow, workflow.Steps, nil)
}

// runWorkflowSteps runs steps (the whole step list, or the tail after an approval
// gate on resume) to a terminal state, or to an approval gate. onFinished, when
// non-nil, runs once the final status is set and before Done closes.
func (e *Engine) runWorkflowSteps(execution *WorkflowExecution, workflow Workflow, steps []Step, onFinished func()) {
	// Close Done channel after all work (including logging) completes.
	// This is the first defer so it runs last (LIFO), after the panic recovery
	// defer below finishes its logging.
	// Retention pruning is the only store work after the terminal write; it runs
	// after Done closes so it never holds up a waiter.
	storedTerminal := false
	defer func() {
		if storedTerminal {
			e.pruneExecutions(execution)
		}
	}()
	defer close(execution.Done)
	// Runs after the panic recovery below and before Done closes, so a waiter
	// released by Done sees the terminal state already written through.
	defer func() { storedTerminal = e.saveExecution(execution) }()

	// A run cancelled before it got here stays cancelled: its context is done, so no step runs.
	if execution.SetStatus(StatusRunning) {
		e.persistExecution(execution)
	}

	var once sync.Once
	finish := func() {
		if onFinished != nil {
			once.Do(onFinished) // a panic in onFinished itself does not call it again
		}
	}
	defer func() {
		if r := recover(); r != nil {
			panicErr := NewWorkflowError(
				ErrorCodeUnknown,
				fmt.Sprintf("workflow panicked: %v", r),
				"",
				"",
				fmt.Errorf("%v", r),
			).WithVariableState(execution.Variables)

			execution.Finish(StatusFailed, time.Now(), panicErr.Error(), panicErr)
			e.logger.Error("Workflow execution panicked",
				"execution_id", execution.ID,
				"error", panicErr.FullError())
			finish()
		}
	}()

	// Execute the root steps
	err := e.executeSteps(execution.Context, steps, execution)

	if e.endEarly(execution, workflow, err) {
		finish()
		return
	}

	endTime := time.Now()

	if err != nil {
		// If the execution context was explicitly cancelled (via CancelExecution),
		// treat this as a cancellation rather than a failure. This prevents the
		// async goroutine from overriding StatusCancelled with StatusFailed.
		// Context timeout (DeadlineExceeded) is still treated as a failure.
		if execution.Context.Err() == context.Canceled {
			execution.Finish(StatusCancelled, endTime, "", nil)
			e.logger.Info("Workflow execution cancelled",
				"execution_id", execution.ID)
		} else {
			// Handle workflow-level error
			var workflowErr *WorkflowError
			if wfErr, ok := err.(*WorkflowError); ok {
				workflowErr = wfErr
			} else {
				workflowErr = NewWorkflowError(
					ErrorCodeStepExecution,
					err.Error(),
					execution.GetCurrentStep(),
					"",
					err,
				).WithVariableState(execution.Variables)
			}

			execution.Finish(StatusFailed, endTime, workflowErr.Error(), workflowErr)
			e.logger.Error("Workflow execution failed",
				"execution_id", execution.ID,
				"error", workflowErr.FullError())
		}
	} else {
		execution.Finish(StatusCompleted, endTime, "", nil)
		e.logger.Info("Workflow execution completed",
			"execution_id", execution.ID,
			"duration", endTime.Sub(execution.StartTime))
	}
	finish()
}

// endEarly ends the run without the failed/completed bookkeeping when it has
// suspended at an approval gate, or when a restricted run was stopped by its
// guard or a bound (which ends with the recorded reason even when a try block or
// an error policy swallowed the step error). It reports whether it did.
func (e *Engine) endEarly(execution *WorkflowExecution, workflow Workflow, err error) bool {
	if isAwaitingApproval(err) {
		e.suspendAtApprovalGate(execution, workflow)
		return true
	}
	return e.finishOriginStop(execution) || e.finishRestrictedStop(execution)
}

// executeSteps executes a list of steps based on their type
func (e *Engine) executeSteps(ctx context.Context, steps []Step, execution *WorkflowExecution) error {
	if execution.Restricted != nil {
		if err := e.admitRestrictedIteration(ctx, steps); err != nil {
			return err
		}
	}
	return e.executeStepsWithRetry(ctx, steps, execution, true)
}

func (e *Engine) executeStepsWithRetry(ctx context.Context, steps []Step, execution *WorkflowExecution, enableRetry bool) error {
	for i := 0; i < len(steps); i++ {
		step := steps[i]
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			if err := e.executeStep(ctx, step, execution); err != nil {
				// Check if it's a loop control error (break/continue)
				if _, isLoopControl := err.(*LoopControlError); isLoopControl {
					// Propagate loop control errors without handling
					return err
				}

				// An approval gate suspends the run; it is not a failure
				if isAwaitingApproval(err) {
					return err
				}

				// Convert error to WorkflowError if needed
				var workflowErr *WorkflowError
				if wfErr, ok := err.(*WorkflowError); ok {
					workflowErr = wfErr
				} else {
					workflowErr = NewWorkflowError(
						ErrorCodeStepExecution,
						err.Error(),
						step.Name,
						step.Type,
						err,
					).WithVariableState(execution.Variables)
				}

				// Handle error using the error handler only if retry is enabled
				if enableRetry {
					decision := e.errorHandler.HandleError(ctx, workflowErr, execution)

					switch decision.Action {
					case ErrorActionStop:
						e.logger.Error("Stopping workflow execution due to error",
							"step", step.Name,
							"error", workflowErr.FullError(),
							"decision", decision.Message)
						return workflowErr
					case ErrorActionContinue:
						e.logger.Warn("Continuing workflow execution after error",
							"step", step.Name,
							"error", workflowErr.Error(),
							"decision", decision.Message)
						continue
					case ErrorActionRetry:
						// enableRetry=false in try/catch blocks — retry loop must not activate
						retryConfig := retryConfigForStep(step)
						if retryConfig == nil || retryConfig.MaxAttempts <= 1 {
							return workflowErr
						}
						var lastRetryErr error = workflowErr
						for attempt := 1; e.errorHandler.ShouldRetry(workflowErr, attempt, retryConfig); attempt++ {
							delay := e.errorHandler.CalculateRetryDelay(attempt-1, retryConfig)
							if delay > 0 {
								e.logger.Info("Retrying step after delay",
									"step", step.Name,
									"delay", delay,
									"attempt", attempt)
								select {
								case <-ctx.Done():
									return ctx.Err()
								case <-time.After(delay):
								}
							}
							e.logger.Info("Retrying failed step",
								"step", step.Name,
								"attempt", attempt)
							lastRetryErr = e.executeStep(ctx, step, execution)
							retryKey := StepResultKey(step)
							if result, exists := execution.GetStepResult(retryKey); exists {
								result.RetryCount = attempt
								e.recordStepResult(execution, retryKey, result)
							}
							if lastRetryErr == nil {
								break
							}
							if wfErr, ok := lastRetryErr.(*WorkflowError); ok {
								workflowErr = wfErr
							} else {
								workflowErr = NewWorkflowError(
									ErrorCodeStepExecution,
									lastRetryErr.Error(),
									step.Name,
									step.Type,
									lastRetryErr,
								).WithVariableState(execution.Variables)
							}
						}
						if lastRetryErr != nil {
							return workflowErr
						}
					case ErrorActionContinueWith:
						targetName := decision.ContinueWith
						targetIdx := -1
						for j := i + 1; j < len(steps); j++ {
							if steps[j].Name == targetName {
								targetIdx = j
								break
							}
						}
						if targetIdx == -1 {
							return NewWorkflowError(
								ErrorCodeStepExecution,
								fmt.Sprintf("continue_with target step not found: %s", targetName),
								step.Name,
								step.Type,
								workflowErr,
							).WithVariableState(execution.Variables)
						}
						e.logger.Warn("Continuing workflow from target step after error",
							"step", step.Name,
							"target", targetName,
							"decision", decision.Message)
						i = targetIdx - 1 // loop post-statement (i++) advances to targetIdx
					case ErrorActionFallback:
						if step.ErrorHandling == nil || step.ErrorHandling.FallbackStep == nil {
							e.logger.Error("No fallback step configured, stopping workflow",
								"step", step.Name,
								"error", workflowErr.FullError())
							return workflowErr
						}
						e.logger.Info("Executing fallback step after error",
							"step", step.Name,
							"fallback", step.ErrorHandling.FallbackStep.Name,
							"decision", decision.Message)
						fallback := *step.ErrorHandling.FallbackStep
						fallback.ID = step.ID + ".fallback"
						if fallbackErr := e.executeStep(ctx, fallback, execution); fallbackErr != nil {
							e.logger.Error("Fallback step also failed",
								"step", step.Name,
								"fallback", step.ErrorHandling.FallbackStep.Name,
								"error", fallbackErr.Error())
							return workflowErr // return the original error
						}
					default:
						return workflowErr
					}
				} else {
					// When retry is disabled (e.g., in try/catch blocks), return error immediately
					return workflowErr
				}
			}
		}
	}
	return nil
}

// executeStep executes a single step based on its type
func (e *Engine) executeStep(ctx context.Context, step Step, execution *WorkflowExecution) error {
	key := StepResultKey(step)
	execution.SetCurrentStep(key)

	e.logger.Info("Executing step",
		"execution_id", execution.ID,
		"step", step.Name,
		"type", step.Type)

	// Check for pause status before executing step
	if err := waitWhilePaused(ctx, execution); err != nil {
		return err
	}

	// Check for debug sessions and breakpoints
	if err := e.checkDebugBreakpoints(execution, step.Name); err != nil {
		return err
	}

	// A run whose origin is no longer live starts no step (Epic #6900); the refused
	// step is not recorded as started.
	if err := e.admitOrigin(ctx, execution, step); err != nil {
		return err
	}

	startTime := time.Now()
	result := StepResult{
		Status:    StatusRunning,
		StartTime: startTime,
	}

	// Store initial result safely
	e.recordStepResult(execution, key, result)

	err := e.dispatchStep(ctx, step, execution, key)

	// Get the current result (which may have been updated by the step execution)
	currentResult, exists := execution.GetStepResult(key)
	if exists {
		result = currentResult
	}

	// Update result safely
	endTime := time.Now()
	result.EndTime = &endTime
	result.Duration = endTime.Sub(startTime)

	if isAwaitingApproval(err) {
		result.Status = StatusAwaitingApproval
	} else if err != nil {
		result.Status = StatusFailed
		result.Error = err.Error()

		// Store detailed error information
		var workflowErr *WorkflowError
		if wfErr, ok := err.(*WorkflowError); ok {
			workflowErr = wfErr
		} else {
			workflowErr = NewWorkflowError(
				ErrorCodeStepExecution,
				err.Error(),
				step.Name,
				step.Type,
				err,
			).WithVariableState(execution.Variables)
		}
		result.ErrorDetails = workflowErr
	} else {
		result.Status = StatusCompleted
	}

	// Add execution trace entry
	AddExecutionTrace(execution, key, step.Name, step.Type, result.Status, result.Duration, execution.Variables, "", 0)

	e.recordStepResult(execution, key, result)
	return err
}

// waitWhilePaused waits until execution is no longer paused, or returns the error of ctx
// when that ends first.
func waitWhilePaused(ctx context.Context, execution *WorkflowExecution) error {
	for execution.GetStatus() == StatusPaused {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
			// Check again
		}
	}
	return nil
}

// dispatchStep runs step through the executor for its type. A restricted
// execution first counts the step against its bounds and run guard. Every
// execution, grant-bound or not, then checks the step against the permission list of
// the version it runs (checkDispatchedStep), so a step reached through a path the
// start-time walk cannot see (a step built at run time, a fan-out worker) is refused
// here before anything runs.
func (e *Engine) dispatchStep(ctx context.Context, step Step, execution *WorkflowExecution, key string) error {
	if execution.Restricted != nil {
		if err := e.admitRestrictedStep(ctx, step); err != nil {
			return err
		}
		ctx = markRestrictedLoopBody(ctx, step)
	}
	run, ok := stepRunners[step.Type]
	if !ok {
		return fmt.Errorf("unknown step type: %s", step.Type)
	}
	if err := e.checkDispatchedStep(ctx, execution, step); err != nil {
		return err
	}
	return run(e, ctx, step, execution, key)
}

// stepRunner runs one step through the executor for its type.
type stepRunner func(e *Engine, ctx context.Context, step Step, execution *WorkflowExecution, key string) error

// stepRunners maps each step type to its executor. It is filled by init because
// the executors reach executeStep again (nested steps), which would otherwise be
// an initialization cycle.
var stepRunners map[StepType]stepRunner

// plainRunner adapts an executor that does not need the step result key.
func plainRunner(run func(e *Engine, ctx context.Context, step Step, execution *WorkflowExecution) error) stepRunner {
	return func(e *Engine, ctx context.Context, step Step, execution *WorkflowExecution, _ string) error {
		return run(e, ctx, step, execution)
	}
}

// holdingBranches wraps a step runner that starts concurrent work: the branches count
// returns are reserved against the grant-bound run's concurrent-branch bound for the
// step's duration (nothing in a plain run).
func holdingBranches(count func(Step, *WorkflowExecution) int, run func(e *Engine, ctx context.Context, step Step, execution *WorkflowExecution) error) stepRunner {
	return func(e *Engine, ctx context.Context, step Step, execution *WorkflowExecution, _ string) error {
		release, err := e.holdBranches(ctx, step, count(step, execution))
		if err != nil {
			return err
		}
		defer release()
		return run(e, ctx, step, execution)
	}
}

// fanOutRunner runs a fan-out step: the data source is read once, the workers it runs at
// once are reserved against a grant-bound run's concurrent branches, and the same slice
// is what the workers are started over.
func fanOutRunner(e *Engine, ctx context.Context, step Step, execution *WorkflowExecution, _ string) error {
	data, err := fanOutData(step, execution)
	if err != nil || len(data) == 0 {
		if err == nil {
			e.logger.Info("Fan-out with empty data source", "step", step.Name)
		}
		return err
	}
	release, err := e.holdBranches(ctx, step, fanOutWorkers(step.FanOut, len(data)))
	if err != nil {
		return err
	}
	defer release()
	return e.executeFanOutStep(ctx, step, execution, data)
}

// fanOutData reads the data source of a fan-out step as a slice.
func fanOutData(step Step, execution *WorkflowExecution) ([]interface{}, error) {
	if step.FanOut == nil {
		return nil, NewWorkflowError(
			ErrorCodeValidation,
			"fan-out configuration is required",
			step.Name,
			step.Type,
			fmt.Errorf("fan-out configuration is nil"),
		).WithVariableState(execution.GetVariables())
	}
	dataSource, exists := execution.GetVariable(step.FanOut.DataSource)
	if !exists {
		return nil, fmt.Errorf("step %s: data source variable '%s' not found", step.Name, step.FanOut.DataSource)
	}
	dataSlice, ok := dataSource.([]interface{})
	if !ok {
		return nil, fmt.Errorf("step %s: data source must be an array, got %T", step.Name, dataSource)
	}
	return dataSlice, nil
}

// fanOutWorkers is how many workers a fan-out over items runs at once: every item, or
// MaxConcurrency at a time when it is set.
func fanOutWorkers(config *FanOutConfig, items int) int {
	if config.MaxConcurrency > 0 && config.MaxConcurrency < items {
		return config.MaxConcurrency
	}
	return items
}

func init() {
	extension := func(e *Engine, ctx context.Context, step Step, execution *WorkflowExecution, key string) error {
		return e.executeExtensionStep(ctx, step, execution, key)
	}
	stepRunners = map[StepType]stepRunner{
		StepTypeTask:        plainRunner((*Engine).executeTaskStep),
		StepTypeSequential:  plainRunner((*Engine).executeSequentialStep),
		StepTypeParallel:    plainRunner((*Engine).executeParallelStep),
		StepTypeConditional: plainRunner((*Engine).executeConditionalStep),
		StepTypeHTTP:        plainRunner((*Engine).executeHTTPStep),
		StepTypeAPI:         plainRunner((*Engine).executeAPIStep),
		StepTypeWebhook:     plainRunner((*Engine).executeWebhookStep),
		StepTypeNotify:      plainRunner((*Engine).executeNotifyStep),
		StepTypeDelay:       plainRunner((*Engine).executeDelayStep),
		StepTypeApproval: plainRunner(func(e *Engine, _ context.Context, step Step, _ *WorkflowExecution) error {
			return e.executeApprovalStep(step)
		}),
		StepTypeFor:      plainRunner((*Engine).executeForStep),
		StepTypeWhile:    plainRunner((*Engine).executeWhileStep),
		StepTypeForeach:  plainRunner((*Engine).executeForeachStep),
		StepTypeSwitch:   plainRunner((*Engine).executeSwitchStep),
		StepTypeTry:      plainRunner((*Engine).executeTryStep),
		StepTypeWorkflow: plainRunner((*Engine).executeWorkflowStep),
		StepTypeBreak: plainRunner(func(_ *Engine, _ context.Context, step Step, _ *WorkflowExecution) error {
			return NewBreakError(step.Name)
		}),
		StepTypeContinue: plainRunner(func(_ *Engine, _ context.Context, step Step, _ *WorkflowExecution) error {
			return NewContinueError(step.Name)
		}),
		StepTypeBarrier:               plainRunner((*Engine).executeBarrierStep),
		StepTypeSemaphore:             plainRunner((*Engine).executeSemaphoreStep),
		StepTypeLock:                  plainRunner((*Engine).executeLockStep),
		StepTypeWaitGroup:             plainRunner((*Engine).executeWaitGroupStep),
		StepTypeFanOut:                fanOutRunner,
		StepTypeFanIn:                 plainRunner((*Engine).executeFanInStep),
		StepTypeErrorWorkflow:         plainRunner((*Engine).executeErrorWorkflowStep),
		StepTypeComposite:             holdingBranches(componentBranches, (*Engine).executeCompositeStep),
		StepTypeTransform:             extension,
		StepTypeQueryRingHealth:       extension,
		StepTypeSetHARole:             extension,
		StepTypeMoveResourceToCluster: extension,
		StepTypeScript: func(e *Engine, ctx context.Context, step Step, execution *WorkflowExecution, key string) error {
			return e.executeScriptStep(ctx, step, execution, key)
		},
	}
}

// executeExtensionStep runs a step whose executor the controller injects at
// construction (transform, ring health, set_ha_role, move_resource_to_cluster).
// An unset executor is a clear error, never a nil dereference.
func (e *Engine) executeExtensionStep(ctx context.Context, step Step, execution *WorkflowExecution, key string) error {
	var result StepResult
	var err error
	switch step.Type {
	case StepTypeTransform:
		if e.transformExecutor == nil {
			return fmt.Errorf("transform executor not configured")
		}
		result, err = e.transformExecutor.ExecuteTransformStep(ctx, step, execution)
	case StepTypeQueryRingHealth:
		if e.ringHealthExecutor == nil {
			return fmt.Errorf("ring health executor not configured")
		}
		result, err = e.ringHealthExecutor.ExecuteRingHealthStep(ctx, step, execution)
	case StepTypeSetHARole:
		if e.setHARoleExecutor == nil {
			return fmt.Errorf("set_ha_role executor not configured")
		}
		result, err = e.setHARoleExecutor.ExecuteSetHARoleStep(ctx, step, execution)
	default:
		if e.moveResourceToClusterExecutor == nil {
			return fmt.Errorf("move_resource_to_cluster executor not configured")
		}
		result, err = e.moveResourceToClusterExecutor.ExecuteMoveResourceToClusterStep(ctx, step, execution)
	}
	e.recordStepResult(execution, key, result)
	return err
}

// executeScriptStep runs a script step. It runs only in a restricted execution or
// in one whose version's Publication verified at start, and only when the engine
// was built with a script executor; either missing is a clear error. This is the
// backstop behind the start-time walk: a step the walk missed still fails closed.
func (e *Engine) executeScriptStep(ctx context.Context, step Step, execution *WorkflowExecution, key string) error {
	switch {
	case execution.noScripts, execution.Restricted == nil && !execution.PublicationVerified:
		return ErrScriptStepNotRestricted
	case e.scriptExecutor == nil:
		return fmt.Errorf("script executor not configured")
	}
	result, err := e.scriptExecutor.ExecuteStep(ctx, step, execution)
	e.recordStepResult(execution, key, result)
	return err
}

// executeTaskStep executes a module task
func (e *Engine) executeTaskStep(ctx context.Context, step Step, execution *WorkflowExecution) error {
	if step.Module == "" {
		return NewWorkflowError(
			ErrorCodeValidation,
			"module is required for task steps",
			step.Name,
			step.Type,
			nil,
		).WithVariableState(execution.Variables)
	}

	// Create module instance
	var module modules.Module
	var err error
	if tl, ok := e.moduleFactory.(TenantModuleLoader); ok {
		tenantID, _ := ctx.Value(ctxkeys.TenantID).(string)
		module, err = tl.CreateTenantModuleInstance(ctx, step.Module, tenantID)
	} else {
		module, err = e.moduleFactory.CreateModuleInstance(step.Module)
	}
	if err != nil {
		return NewWorkflowError(
			ErrorCodeModuleExecution,
			"failed to create module instance",
			step.Name,
			step.Type,
			err,
		).WithVariableState(execution.Variables).WithDetails("module", step.Module)
	}

	// Stop the module process when the step ends, on success and on error, so a
	// process holding a Graph credential never outlives its step.
	if stopper, ok := module.(interface{ Stop() error }); ok {
		defer func() {
			if stopErr := stopper.Stop(); stopErr != nil {
				e.logger.Warn("Failed to stop module process",
					"step", step.Name,
					"error", logging.SanitizeLogValue(stopErr.Error()))
			}
		}()
	}

	// Create resource ID from step name
	resourceID := step.Name

	// Create config state from step config
	var configState modules.ConfigState = &genericConfigState{data: step.Config}

	// Execute the module
	_, err = module.Get(ctx, resourceID)
	if err != nil {
		// If resource doesn't exist, proceed with Set
		e.logger.Info("Resource not found, creating new",
			"step", step.Name,
			"resource", resourceID)
	}

	// Apply configuration
	if err := module.Set(ctx, resourceID, configState); err != nil {
		return NewWorkflowError(
			ErrorCodeModuleExecution,
			"failed to apply module configuration",
			step.Name,
			step.Type,
			err,
		).WithVariableState(execution.Variables).WithDetails("module", step.Module).WithDetails("resource_id", resourceID)
	}

	// Verify by getting current state
	finalState, err := module.Get(ctx, resourceID)
	if err != nil {
		e.logger.Warn("Failed to verify final state",
			"step", step.Name,
			"error", err)
	} else {
		// Store output in variables safely
		if finalState != nil {
			e.mutex.Lock()
			execution.SetVariable(step.Name+"_result", finalState.AsMap())
			e.mutex.Unlock()
		}
	}

	return nil
}

// executeSequentialStep executes child steps sequentially
func (e *Engine) executeSequentialStep(ctx context.Context, step Step, execution *WorkflowExecution) error {
	return e.executeSteps(ctx, step.Steps, execution)
}

// executeParallelStep executes child steps in parallel
func (e *Engine) executeParallelStep(ctx context.Context, step Step, execution *WorkflowExecution) error {
	if execution.Restricted != nil {
		if err := e.admitRestrictedFanOut(ctx, step); err != nil {
			return err
		}
	}
	releaseBranches, err := e.holdBranches(ctx, step, len(step.Steps))
	if err != nil {
		return err
	}
	defer releaseBranches()
	var wg sync.WaitGroup
	errChan := make(chan error, len(step.Steps))

	for _, childStep := range step.Steps {
		wg.Add(1)
		go func(s Step) {
			defer wg.Done()
			if err := e.executeStep(ctx, s, execution); err != nil {
				errChan <- fmt.Errorf("parallel step %s failed: %w", s.Name, err)
			}
		}(childStep)
	}

	wg.Wait()
	close(errChan)

	// Check for errors
	var errors []error
	for err := range errChan {
		errors = append(errors, err)
	}

	if len(errors) > 0 {
		return fmt.Errorf("parallel execution failed with %d errors: %v", len(errors), errors[0])
	}

	return nil
}

// executeConditionalStep executes child steps based on condition
func (e *Engine) executeConditionalStep(ctx context.Context, step Step, execution *WorkflowExecution) error {
	if step.Condition == nil {
		return fmt.Errorf("condition is required for conditional steps")
	}

	// Get variables safely
	e.mutex.Lock()
	variablesCopy := make(map[string]interface{})
	for k, v := range execution.Variables {
		variablesCopy[k] = v
	}
	e.mutex.Unlock()

	shouldExecute, err := e.evaluateCondition(step.Condition, variablesCopy)
	if err != nil {
		return fmt.Errorf("failed to evaluate condition: %w", err)
	}

	if !shouldExecute {
		e.logger.Info("Condition not met, skipping conditional step",
			"step", step.Name)
		return nil
	}

	return e.executeSteps(ctx, step.Steps, execution)
}

// CancelExecution cancels a workflow execution this node runs, or one that waits for an
// approval. A cancelled run stays cancelled on every node and after a restart: its approval
// is closed in the store. When that fails it returns an error: a run that waits still waits,
// and a run at work is stopped and its approval closed by the next recovery that can. Only
// when the run could not be stored either does a restart, or the end of the claim lease,
// resume it. An execution that completed or failed before the cancel is ErrExecutionEnded; a
// second cancel of a cancelled one is not an error. A run that another node continues is
// business.ErrApprovalAlreadyDecided, and goes on there.
func (e *Engine) CancelExecution(executionID string) error {
	e.mutex.RLock()
	execution, exists := e.executions[executionID]
	e.mutex.RUnlock()

	if !exists {
		return fmt.Errorf("%w: %s", ErrExecutionNotFound, executionID)
	}

	if execution.Cancel == nil {
		return nil
	}
	takenOver := e.takenOver(execution)
	if takenOver {
		e.letGoOf(execution) // before it is stopped: its end must not end the claim of the other node
	}
	// A run at work is cancelled before its context is, so a step that swallows the
	// interruption cannot complete the run in between.
	waits := execution.cancelUnlessWaiting(time.Now())
	execution.Cancel()
	execution.gateMu.Lock()
	defer execution.gateMu.Unlock()
	if execution.endedUncancelled() {
		return ErrExecutionEnded
	}
	switch {
	case takenOver:
		return errRunContinued
	case waits:
		return e.cancelWaiting(execution)
	}
	return e.closeCancelled(execution)
}

// closeCancelled stores a run that was cancelled at work and closes its approvals. The caller
// holds execution.gateMu.
func (e *Engine) closeCancelled(execution *WorkflowExecution) error {
	atGate := execution.waitsFor.Load() != nil
	if !atGate {
		e.persistExecution(execution) // first: it says that the run is over when the claim stays open
	}
	err := e.closeGates(execution)
	if errors.Is(err, errRunContinued) {
		e.letGoOf(execution)
		return err
	}
	if atGate {
		execution.unsettled.Store(false)
		e.persistExecution(execution)
		e.endCancelledTail(execution)
	}
	e.dropCheckpoint(execution)
	return err
}

// cancelWaiting cancels a run that waits at its gate. The approval is closed first: when that
// fails the run still waits. The caller holds execution.gateMu.
func (e *Engine) cancelWaiting(execution *WorkflowExecution) error {
	if err := e.closeGates(execution); err != nil {
		return err
	}
	execution.Finish(StatusCancelled, time.Now(), "", nil)
	execution.cancelUnlessWaiting(time.Now()) // stores that a cancel ended it
	e.persistExecution(execution)
	e.dropCheckpoint(execution)
	e.endGrantBinding(execution)
	return nil
}

// PauseExecution pauses a running workflow execution
func (e *Engine) PauseExecution(executionID string) error {
	e.mutex.Lock()
	defer e.mutex.Unlock()

	execution, exists := e.executions[executionID]
	if !exists {
		return fmt.Errorf("execution not found: %s", executionID)
	}

	if execution.GetStatus() != StatusRunning || !execution.SetStatus(StatusPaused) {
		return fmt.Errorf("cannot pause execution in status: %s", execution.GetStatus())
	}

	e.logger.Info("Paused workflow execution",
		"execution_id", executionID,
		"workflow", execution.WorkflowName)

	return nil
}

// ResumeExecution resumes a paused workflow execution
func (e *Engine) ResumeExecution(executionID string) error {
	e.mutex.Lock()
	defer e.mutex.Unlock()

	execution, exists := e.executions[executionID]
	if !exists {
		return fmt.Errorf("execution not found: %s", executionID)
	}

	if execution.GetStatus() != StatusPaused || !execution.SetStatus(StatusRunning) {
		return fmt.Errorf("cannot resume execution in status: %s", execution.GetStatus())
	}

	e.logger.Info("Resumed workflow execution",
		"execution_id", executionID,
		"workflow", execution.WorkflowName)

	return nil
}

// GetDebugEngine returns the debug engine for this workflow engine
func (e *Engine) GetDebugEngine() DebugEngine {
	return e.debugEngine
}

// WorkflowResolver resolves a workflow that a running execution references by
// name (a nested workflow step, an error workflow, a composite component). It is
// given the execution's authenticated tenant and must resolve only within it
// (Issue #4638).
// It returns the stored version, so the composed workflow runs under that version's
// own permission list.
type WorkflowResolver func(ctx context.Context, tenantID, name string) (*VersionedWorkflow, error)

// SetWorkflowResolver wires how executions resolve workflows by name. The
// controller resolves through the execution tenant's workflow store; once a
// resolver is set the in-memory registry is never consulted, so a name can never
// resolve to another tenant's workflow.
func (e *Engine) SetWorkflowResolver(resolver WorkflowResolver) {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	e.workflowResolver = resolver
}

// WorkflowVersionResolver resolves exactly version of name in tenantID's workflow store:
// the version a run's verified Publication binds for a workflow it calls. Like
// WorkflowResolver it resolves only within the tenant it is given, the tenant that owns
// the calling definition. A version the store does not hold is an error or nil.
type WorkflowVersionResolver func(ctx context.Context, tenantID, name, version string) (*VersionedWorkflow, error)

// SetWorkflowVersionResolver wires how a run whose verified Publication binds the
// workflows it calls resolves each of them at its bound version. Without one, every
// call of such a run is refused.
func (e *Engine) SetWorkflowVersionResolver(resolver WorkflowVersionResolver) {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	e.workflowVersionResolver = resolver
}

// SetComposedWorkflowCheck wires the check every version a run calls passes when it
// loads (loadWorkflowByName), right after the WorkflowResolver returns it and before
// anything of it runs. The controller installs NewComposedWorkflowCheck where it installs
// the resolver.
func (e *Engine) SetComposedWorkflowCheck(check ComposedWorkflowCheck) {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	e.composedWorkflowCheck = check
}

// RegisterWorkflow adds a workflow to the engine's in-memory registry so it can
// be resolved by name via loadWorkflowByName when no WorkflowResolver is set.
func (e *Engine) RegisterWorkflow(workflow Workflow) {
	e.mutex.Lock()
	defer e.mutex.Unlock()
	e.workflows[workflow.Name] = workflow
}

// checkDebugBreakpoints checks if execution should pause at a breakpoint. It returns the
// error of the run's context when the run was cancelled while it was paused: the step it
// was paused on must not start.
func (e *Engine) checkDebugBreakpoints(execution *WorkflowExecution, stepName string) error {
	// Find any debug sessions for this execution
	if e.debugEngine != nil {
		sessions, err := e.debugEngine.ListDebugSessions()
		if err != nil {
			return nil
		}

		for _, session := range sessions {
			if session.ExecutionID == execution.ID {
				// Check if there's a breakpoint for this step
				if breakpoint, shouldBreak := e.debugEngine.checkBreakpoint(session, stepName, execution.GetVariables()); shouldBreak {
					e.logger.Info("Breakpoint hit",
						"execution_id", execution.ID,
						"step", stepName,
						"breakpoint_id", breakpoint.ID)

					// Pause execution
					execution.SetStatus(StatusPaused)

					// Update debug session status
					session.mutex.Lock()
					session.Status = DebugStatusBreakpoint
					session.CurrentStep = stepName
					session.mutex.Unlock()

					// Wait for debug commands
					e.waitForDebugCommands(session, execution)
					if err := execution.Context.Err(); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

// waitForDebugCommands waits for debug commands while paused at a breakpoint
func (e *Engine) waitForDebugCommands(session *DebugSession, execution *WorkflowExecution) {
	for {
		select {
		case command := <-session.stepChan:
			if applyDebugCommand(session, execution, command) {
				return
			}
		case <-session.Context.Done():
			return
		case <-execution.Context.Done():
			// A cancelled run leaves the breakpoint: the step that started it waits for its end.
			return
		case <-time.After(100 * time.Millisecond):
			// Check if execution status changed externally
			if execution.GetStatus() == StatusRunning {
				return
			}
		}
	}
}

// applyDebugCommand applies one debugger command to a run paused at a breakpoint and
// reports whether the run leaves the breakpoint.
func applyDebugCommand(session *DebugSession, execution *WorkflowExecution, command DebugStepControl) bool {
	leaveAs := func(status DebugStatus) bool {
		execution.SetStatus(StatusRunning)
		session.mutex.Lock()
		session.Status = status
		session.mutex.Unlock()
		return true
	}
	switch command.Action {
	case DebugActionContinue:
		// Resume normal execution
		return leaveAs(DebugStatusActive)
	case DebugActionStep:
		// Execute next step and pause again
		return leaveAs(DebugStatusStepping)
	case DebugActionStop:
		// Stop execution
		execution.Cancel()
		return true
	case DebugActionUpdateVariables:
		for varName, value := range command.VariableUpdates {
			execution.SetVariable(varName, value)
		}
	}
	return false
}

// generateExecutionID generates a unique execution ID.
// Uses an atomic counter to guarantee uniqueness even on Windows
// where time.Now().UnixNano() has ~15.6ms granularity.
func generateExecutionID() string {
	return fmt.Sprintf("exec_%d_%d", time.Now().UnixNano(), executionIDCounter.Add(1))
}

// genericConfigState implements modules.ConfigState for workflow tasks
type genericConfigState struct {
	data map[string]interface{}
}

func (g *genericConfigState) AsMap() map[string]interface{} {
	return g.data
}

func (g *genericConfigState) ToYAML() ([]byte, error) {
	return yaml.Marshal(g.data)
}

func (g *genericConfigState) FromYAML(data []byte) error {
	return yaml.Unmarshal(data, &g.data)
}

func (g *genericConfigState) Validate() error {
	return nil
}

func (g *genericConfigState) GetManagedFields() []string {
	fields := make([]string, 0, len(g.data))
	for key := range g.data {
		fields = append(fields, key)
	}
	return fields
}

// executeTryStep executes a try/catch/finally step with error handling
func (e *Engine) executeTryStep(ctx context.Context, step Step, execution *WorkflowExecution) error {
	if step.Try == nil {
		return NewWorkflowError(
			ErrorCodeValidation,
			"try step missing try configuration",
			step.Name,
			step.Type,
			fmt.Errorf("try configuration is nil"),
		).WithVariableState(execution.GetVariables())
	}

	tryConfig := step.Try
	logger := e.logger.WithField("step", step.Name).WithField("step_type", "try")

	var tryErr error
	var finallyErr error
	var errorHandled bool

	// Execute try block
	logger.InfoCtx(ctx, "Executing try block",
		"operation", "try_execute",
		"step_count", len(tryConfig.Try))

	tryErr = e.executeStepsWithRetry(ctx, tryConfig.Try, execution, false)

	// Handle errors if any occurred in the try block
	if tryErr != nil {
		logger.Debug("Try block failed, checking catch blocks",
			"error", tryErr.Error(),
			"catch_blocks_count", len(tryConfig.Catch))

		// Try to handle the error with catch blocks
		for _, catchBlock := range tryConfig.Catch {
			if e.shouldHandleError(tryErr, catchBlock) {
				logger.InfoCtx(ctx, "Executing catch block",
					"operation", "catch_execute",
					"step_count", len(catchBlock.Steps),
					"error", tryErr.Error())

				catchErr := e.executeSteps(ctx, catchBlock.Steps, execution)
				if catchErr != nil {
					// If catch block fails, return both errors
					logger.Error("Catch block execution failed",
						"catch_error", catchErr.Error(),
						"original_error", tryErr.Error())

					// Wrap the catch error with context about the original error
					if workflowErr, ok := catchErr.(*WorkflowError); ok {
						_ = workflowErr.WithDetails("original_try_error", tryErr.Error())
						tryErr = workflowErr
					} else {
						tryErr = NewWorkflowError(
							ErrorCodeStepExecution,
							fmt.Sprintf("catch block failed: %v (original error: %v)", catchErr, tryErr),
							step.Name,
							step.Type,
							catchErr,
						).WithVariableState(execution.GetVariables()).WithDetails("original_try_error", tryErr.Error())
					}
				} else {
					// Error was handled successfully
					logger.Debug("Error handled by catch block")
					errorHandled = true
					tryErr = nil
				}
				break // Only execute the first matching catch block
			}
		}

		// If no catch block handled the error, the error will propagate
		if !errorHandled {
			logger.Debug("No catch block handled the error")
		}
	} else {
		logger.Debug("Try block completed successfully")
	}

	// Always execute finally block if present
	if len(tryConfig.Finally) > 0 {
		logger.InfoCtx(ctx, "Executing finally block",
			"operation", "finally_execute",
			"step_count", len(tryConfig.Finally))

		finallyErr = e.executeSteps(ctx, tryConfig.Finally, execution)
		if finallyErr != nil {
			logger.Error("Finally block execution failed",
				"finally_error", finallyErr.Error())

			// If both try/catch and finally failed, combine the errors
			if tryErr != nil {
				if workflowErr, ok := finallyErr.(*WorkflowError); ok {
					_ = workflowErr.WithDetails("try_catch_error", tryErr.Error())
					return workflowErr
				} else {
					return NewWorkflowError(
						ErrorCodeStepExecution,
						fmt.Sprintf("finally block failed: %v (try/catch error: %v)", finallyErr, tryErr),
						step.Name,
						step.Type,
						finallyErr,
					).WithVariableState(execution.GetVariables()).WithDetails("try_catch_error", tryErr.Error())
				}
			} else {
				// Only finally failed
				return finallyErr
			}
		} else {
			logger.Debug("Finally block completed successfully")
		}
	}

	// Return the try/catch error if it wasn't handled, otherwise return nil
	// Mark unhandled errors as non-recoverable to prevent retry of the entire try/catch step
	if tryErr != nil {
		if workflowErr, ok := tryErr.(*WorkflowError); ok {
			// Convert to validation error to ensure workflow stops for unhandled errors
			unhandledErr := NewWorkflowError(
				ErrorCodeValidation,
				fmt.Sprintf("unhandled error in try/catch: %s", workflowErr.Message),
				step.Name,
				step.Type,
				workflowErr,
			).WithVariableState(execution.GetVariables()).WithDetails("original_error_code", workflowErr.Code)
			unhandledErr.Recoverable = false
			return unhandledErr
		}
		// For non-WorkflowError, wrap it with validation error code to stop execution
		wrappedErr := NewWorkflowError(
			ErrorCodeValidation, // Use validation error to ensure workflow stops
			fmt.Sprintf("unhandled error in try/catch: %v", tryErr),
			step.Name,
			step.Type,
			tryErr,
		).WithVariableState(execution.GetVariables())
		wrappedErr.Recoverable = false
		return wrappedErr
	}
	return nil
}

// shouldHandleError determines if a catch block should handle the given error
func (e *Engine) shouldHandleError(err error, catchBlock CatchBlock) bool {
	// Convert error to WorkflowError if possible for better error matching
	var workflowErr *WorkflowError
	if we, ok := err.(*WorkflowError); ok {
		workflowErr = we
	} else {
		// For non-WorkflowError, we can only match by error message
		if len(catchBlock.ErrorTypes) > 0 {
			errMsg := err.Error()
			for _, errorType := range catchBlock.ErrorTypes {
				if contains(errMsg, errorType) {
					return true
				}
			}
		}
		return len(catchBlock.ErrorCodes) == 0 && len(catchBlock.ErrorTypes) == 0 // Match all if no specific criteria
	}

	// Match by error codes
	if len(catchBlock.ErrorCodes) > 0 {
		for _, errorCode := range catchBlock.ErrorCodes {
			if workflowErr.Code == errorCode {
				return true
			}
		}
	}

	// Match by error types (string matching in error message)
	if len(catchBlock.ErrorTypes) > 0 {
		errMsg := workflowErr.Error()
		for _, errorType := range catchBlock.ErrorTypes {
			if contains(errMsg, errorType) {
				return true
			}
		}
	}

	// If no specific error codes or types are specified, catch all errors
	return len(catchBlock.ErrorCodes) == 0 && len(catchBlock.ErrorTypes) == 0
}

// contains checks if a string contains a substring (case-insensitive)
func contains(str, substr string) bool {
	// Simple case-insensitive substring matching
	str = strings.ToLower(str)
	substr = strings.ToLower(substr)
	return strings.Contains(str, substr)
}

// executeFanOutStep executes a fan-out step that distributes work across multiple parallel branches
// runFanOutWorker runs one fan-out worker: a copy of the worker template over one data
// item, in an execution derived from the parent (derivedExecution), so the worker keeps
// the run tenant and the run record. It returns the worker's result.
func (e *Engine) runFanOutWorker(workCtx context.Context, step Step, execution *WorkflowExecution, index int, dataItem interface{}) fanOutResult {
	config := step.FanOut

	// Create a copy of the worker template
	workerStep := config.WorkerTemplate
	workerStep.Name = fmt.Sprintf("%s_worker_%d", step.Name, index)
	workerStep.ID = fmt.Sprintf("%s.w%d", step.ID, index)

	// Create new execution context for the worker
	workerExecution := execution.derivedExecution(
		fmt.Sprintf("%s_worker_%d", execution.ID, index),
		fmt.Sprintf("%s_worker_%d", execution.WorkflowName, index),
		workCtx)

	// Set the current data item in a variable (default name is "item")
	itemVarName := "item"
	if config.ResultVariable != "" {
		itemVarName = config.ResultVariable + "_item"
	}
	workerExecution.SetVariable(itemVarName, dataItem)
	workerExecution.SetVariable("index", index)

	// Process step variables
	for varName, varValue := range workerStep.Variables {
		workerExecution.SetVariable(varName, varValue)
	}

	// Execute the worker step
	err := e.executeStep(workCtx, workerStep, workerExecution)

	result := fanOutResult{Index: index}
	if err != nil {
		result.Error = err
		return result
	}
	// Get the result from the worker execution
	if config.ResultVariable != "" {
		if value, exists := workerExecution.GetVariable(config.ResultVariable); exists {
			result.Value = value
		}
	}
	// Also capture step result
	if stepResult, exists := workerExecution.GetStepResult(workerStep.ID); exists {
		result.StepResult = stepResult
	}
	return result
}

func (e *Engine) executeFanOutStep(ctx context.Context, step Step, execution *WorkflowExecution, dataSlice []interface{}) error {
	config := step.FanOut

	e.logger.Info("Starting fan-out", "step", step.Name, "items", len(dataSlice), "max_concurrency", config.MaxConcurrency)

	// Create semaphore for concurrency control if specified
	var semaphore chan struct{}
	if config.MaxConcurrency > 0 {
		semaphore = make(chan struct{}, config.MaxConcurrency)
		for i := 0; i < config.MaxConcurrency; i++ {
			semaphore <- struct{}{}
		}
	}

	// Create context with timeout if specified
	workCtx := ctx
	if config.Timeout > 0 {
		var cancel context.CancelFunc
		workCtx, cancel = context.WithTimeout(ctx, config.Timeout)
		defer cancel()
	}

	// Channel to collect results
	resultsChan := make(chan fanOutResult, len(dataSlice))
	var wg sync.WaitGroup

	// Execute worker for each data item
	for i, item := range dataSlice {
		wg.Add(1)
		go func(index int, dataItem interface{}) {
			defer wg.Done()

			// Acquire semaphore if concurrency is limited
			if semaphore != nil {
				select {
				case <-semaphore:
				case <-workCtx.Done():
					resultsChan <- fanOutResult{Index: index, Error: workCtx.Err()}
					return
				}
				defer func() { semaphore <- struct{}{} }()
			}

			result := e.runFanOutWorker(workCtx, step, execution, index, dataItem)
			resultsChan <- result
		}(i, item)
	}

	// Wait for all workers to complete
	go func() {
		wg.Wait()
		close(resultsChan)
	}()

	// Collect results
	results := make([]fanOutResult, len(dataSlice))
	for result := range resultsChan {
		results[result.Index] = result
	}

	// Check for errors
	var workerErrors []error
	var successfulResults []interface{}
	var stepResults []interface{}

	for _, result := range results {
		if result.Error != nil {
			workerErrors = append(workerErrors, result.Error)
		} else {
			if result.Value != nil {
				successfulResults = append(successfulResults, result.Value)
			}
			if result.StepResult != nil {
				stepResults = append(stepResults, result.StepResult)
			}
		}
	}

	storeFanOutResults(execution, step.Name, config.ResultVariable, successfulResults, stepResults, workerErrors)

	e.logger.Info("Fan-out completed", "step", step.Name, "successful", len(successfulResults), "errors", len(workerErrors))

	// Return error if any workers failed
	if len(workerErrors) > 0 {
		return fmt.Errorf("step %s: %d workers failed: %v", step.Name, len(workerErrors), workerErrors[0])
	}

	return nil
}

// storeFanOutResults stores a fan-out's results in the execution as run variables. The
// worker errors are kept as scrubbed copies: run variables are served by execution reads.
func storeFanOutResults(execution *WorkflowExecution, stepName, resultVariable string, successful, stepResults []interface{}, workerErrors []error) {
	if resultVariable != "" {
		execution.SetVariable(resultVariable, successful)
	}
	execution.SetVariable(stepName+"_results", stepResults)
	execution.SetVariable(stepName+"_errors", scrubVariableValue(workerErrors))
}

// fanOutResult holds the result of a single fan-out worker
type fanOutResult struct {
	Index      int
	Value      interface{}
	StepResult interface{}
	Error      error
}

// retryConfigForStep returns the RetryConfig for a step from its type-specific config,
// or nil if the step type carries no retry config (e.g. StepTypeTask, StepTypeSequential).
func retryConfigForStep(step Step) *RetryConfig {
	switch step.Type {
	case StepTypeHTTP:
		if step.HTTP != nil {
			return step.HTTP.Retry
		}
	case StepTypeAPI:
		if step.API != nil {
			return step.API.Retry
		}
	case StepTypeWebhook:
		if step.Webhook != nil {
			return step.Webhook.Retry
		}
	case StepTypeNotify:
		if step.Notify != nil {
			return step.Notify.Retry
		}
	}
	return nil
}

// rejectionReason names why a start was refused, for the rejection log.
func rejectionReason(cause error) string {
	var inputs *InputsError
	switch {
	case errors.As(cause, &inputs):
		return "invalid_inputs"
	case errors.Is(cause, ErrExecutingVersionOwnerMismatch):
		return "executing_version_owner_mismatch"
	case errors.Is(cause, ErrScriptStepNotRestricted):
		return "script_step_not_permitted"
	}
	return "refused"
}

// recordRejectedExecution stores an execution that failed before starting (its
// inputs violated the workflow's declaration, a script step was not permitted, a
// step was not on the version's permission list, or the executing version's owner did not match
// the run record) so the failure is visible in the execution history. No steps run.
func (e *Engine) recordRejectedExecution(ctx context.Context, workflow Workflow, cause error, record *RunRecord) *WorkflowExecution {
	tenantID, _ := ctx.Value(ctxkeys.TenantID).(string)
	execCtx, cancel := context.WithCancel(ctx)
	execution := &WorkflowExecution{
		ID:           generateExecutionID(),
		WorkflowName: workflow.Name,
		TenantID:     tenantID,
		Record:       record,
		Status:       StatusPending,
		StartTime:    time.Now(),
		StepResults:  make(map[string]StepResult),
		Variables:    make(map[string]interface{}),
		Context:      execCtx,
		Cancel:       cancel,
		Done:         make(chan struct{}),
	}
	execution.Finish(StatusFailed, time.Now(), cause.Error(), nil)
	cancel()
	close(execution.Done)

	e.mutex.Lock()
	e.executions[execution.ID] = execution
	e.mutex.Unlock()
	e.persistExecution(execution)

	e.logger.WithTenant(tenantID).WarnCtx(ctx, "Workflow execution rejected before any step",
		"operation", "workflow_execute",
		"reason", rejectionReason(cause),
		"execution_id", execution.ID,
		"workflow", logging.SanitizeLogValue(workflow.Name),
		"error", logging.SanitizeLogValue(cause.Error()))
	return execution
}
