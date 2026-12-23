// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package workflow

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/operatorpayload"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// bindingWorld is a real workflow store of approvalTestTenant and the publishers whose
// signatures verify in it, with a set-up revocation record per publisher account.
type bindingWorld struct {
	cs         cfgconfig.ConfigStore
	store      *WorkflowStore
	publishers map[string]*enginePublisher
	revoked    map[string]time.Time
}

func newBindingWorld(t *testing.T) *bindingWorld {
	t.Helper()
	cs := pkgtesting.SetupTestStorage(t).GetConfigStore()
	return &bindingWorld{cs: cs, store: NewWorkflowStore(cs, approvalTestTenant),
		publishers: map[string]*enginePublisher{}, revoked: map[string]time.Time{}}
}

// publisher returns the publisher of account id, made on first use.
func (w *bindingWorld) publisher(t *testing.T, id string) *enginePublisher {
	t.Helper()
	if p, ok := w.publishers[id]; ok {
		return p
	}
	p := newEnginePublisher(t)
	p.accountID = id
	w.publishers[id] = p
	return p
}

// verify is VerifyPublication over the world's publishers and revocation records: the
// check a run start makes.
func (w *bindingWorld) verify(ctx context.Context, tenantID string, vw *VersionedWorkflow) error {
	return VerifyPublication(ctx, tenantID, vw,
		func(_ context.Context, id string) (PublicationSigner, error) {
			if p, ok := w.publishers[id]; ok {
				return p, nil
			}
			return nil, nil
		},
		func(_ context.Context, id string) (time.Time, bool, error) {
			at, ok := w.revoked[id]
			return at, ok, nil
		})
}

func (w *bindingWorld) lookup() WorkflowBindingLookup {
	return WorkflowBindingLookup{ConfigStore: w.cs, Verify: w.verify}
}

// put stores name at version with one task step, published by signer unless signer is "".
func (w *bindingWorld) put(t *testing.T, name, version, signer string) *VersionedWorkflow {
	t.Helper()
	sv, err := ParseSemanticVersion(version)
	require.NoError(t, err)
	vw := &VersionedWorkflow{Workflow: Workflow{Name: name, Version: version,
		Steps: []Step{{Name: "work-" + version, Type: StepTypeTask}}}, SemanticVersion: *sv}
	if signer != "" {
		w.publisher(t, signer).publish(t, vw)
	}
	require.NoError(t, w.store.StoreWorkflow(context.Background(), vw))
	return vw
}

// bindingOf is the binding of vw: its name, version and canonical hash.
func bindingOf(t *testing.T, vw *VersionedWorkflow) WorkflowBinding {
	t.Helper()
	hash, err := CanonicalWorkflowHash(vw)
	require.NoError(t, err)
	return WorkflowBinding{Name: vw.Name, Version: vw.SemanticVersion.String(), ContentHash: hash}
}

func callWorkflow(stepName, child string) Step {
	return Step{Name: stepName, Type: StepTypeWorkflow, WorkflowCall: &WorkflowCallConfig{WorkflowName: child}}
}

// callingEverywhere calls one workflow from each place a definition can call one, nested
// where steps nest, and calls "nested" twice.
func callingEverywhere() Workflow {
	return Workflow{
		Name: "caller",
		Steps: []Step{
			{Name: "outer", Type: StepTypeSequential, Steps: []Step{
				callWorkflow("deep", "nested"),
				{Name: "inner", Type: StepTypeParallel, Steps: []Step{callWorkflow("deeper", "nested")}},
			}},
			{Name: "on-error", Type: StepTypeErrorWorkflow, ErrorWorkflow: &ErrorWorkflowConfig{WorkflowName: "error-step"}},
			{Name: "compose", Type: StepTypeComposite, Composite: &CompositeConfig{Strategy: CompositionStrategySequential,
				Components: []WorkflowComponent{{Name: "c1", WorkflowName: "component-a"}, {Name: "c2", WorkflowName: "component-b"}}}},
			{Name: "fan", Type: StepTypeFanOut, FanOut: &FanOutConfig{DataSource: "items",
				WorkerTemplate: callWorkflow("worker", "fanout-worker")}},
			{Name: "guarded", Type: StepTypeTry, Try: &TryConfig{
				Try:     []Step{callWorkflow("attempt", "try-body")},
				Catch:   []CatchBlock{{Steps: []Step{callWorkflow("recover", "catch-body")}}},
				Finally: []Step{callWorkflow("cleanup", "finally-body")},
			}},
			{Name: "pick", Type: StepTypeSwitch, Switch: &SwitchConfig{Variable: "v",
				Cases:   []SwitchCase{{Value: "a", Steps: []Step{callWorkflow("case-a", "switch-case")}}},
				Default: []Step{callWorkflow("otherwise", "switch-default")}}},
			{Name: "risky", Type: StepTypeTask, ErrorHandling: &ErrorHandlingConfig{
				FallbackStep: &Step{Name: "fallback", Type: StepTypeSequential, Steps: []Step{callWorkflow("fall", "fallback")}}}},
		},
		ErrorWorkflows: []ErrorWorkflowConfig{{WorkflowName: "workflow-level"}},
	}
}

func TestResolveWorkflowBindings_BindsEveryCallAtEveryKindAndDepth(t *testing.T) {
	w := newBindingWorld(t)
	names := []string{"catch-body", "component-a", "component-b", "error-step", "fallback", "fanout-worker", "finally-body",
		"nested", "switch-case", "switch-default", "try-body", "workflow-level"}
	want := make([]WorkflowBinding, 0, len(names))
	for _, name := range names {
		want = append(want, bindingOf(t, w.put(t, name, "1.0.0", "publisher-1")))
	}
	caller := versionOf(callingEverywhere(), 1)

	got, err := ResolveWorkflowBindings(context.Background(), approvalTestTenant, caller, w.lookup())
	require.NoError(t, err)
	assert.Equal(t, want, got, "one binding per called name, sorted by name")

	found, err := ContainsWorkflowReference(caller.Workflow)
	require.NoError(t, err)
	assert.True(t, found, "the walk that binds is the walk that finds a call")
}

func TestResolveWorkflowBindings_ChoosesHighestVersionThatVerifies(t *testing.T) {
	w := newBindingWorld(t)
	v100 := w.put(t, "child", "1.0.0", "publisher-1")
	v110 := w.put(t, "child", "1.1.0", "revoked-publisher")
	edited := w.put(t, "child", "1.2.0", "publisher-1")
	edited.Steps[0].Name = "edited after publishing"
	require.NoError(t, w.store.StoreWorkflow(context.Background(), edited))
	w.put(t, "child", "2.0.0", "") // newest, never published
	w.revoked["revoked-publisher"] = v110.Publication.ExpiresAt.Add(time.Hour)
	caller := versionOf(Workflow{Name: "caller", Steps: []Step{callWorkflow("call", "child")}}, 1)

	got, err := ResolveWorkflowBindings(context.Background(), approvalTestTenant, caller, w.lookup())
	require.NoError(t, err)
	assert.Equal(t, []WorkflowBinding{bindingOf(t, v100)}, got,
		"not the newer unpublished version, the revoked publisher's version or the edited one")

	delete(w.revoked, "revoked-publisher")
	got, err = ResolveWorkflowBindings(context.Background(), approvalTestTenant, caller, w.lookup())
	require.NoError(t, err)
	assert.Equal(t, []WorkflowBinding{bindingOf(t, v110)}, got, "without the revocation the higher version binds")
}

func TestResolveWorkflowBindings_Refusals(t *testing.T) {
	cases := map[string]Workflow{
		"never published": {Name: "caller", Steps: []Step{callWorkflow("call", "unpublished")}},
		"no such workflow": {Name: "caller", Steps: []Step{
			{Name: "on-error", Type: StepTypeErrorWorkflow, ErrorWorkflow: &ErrorWorkflowConfig{WorkflowName: "ghost"}}}},
		"workflow_path": {Name: "caller", Steps: []Step{{Name: "call", Type: StepTypeWorkflow,
			WorkflowCall: &WorkflowCallConfig{WorkflowPath: "workflows/child.yaml"}}}},
		"workflow_path beside a name": {Name: "caller", Steps: []Step{{Name: "call", Type: StepTypeWorkflow,
			WorkflowCall: &WorkflowCallConfig{WorkflowName: "published", WorkflowPath: "workflows/child.yaml"}}}},
		"workflow step names nothing":       {Name: "caller", Steps: []Step{{Name: "call", Type: StepTypeWorkflow}}},
		"workflow step with an empty name":  {Name: "caller", Steps: []Step{callWorkflow("call", "")}},
		"error_workflow step names nothing": {Name: "caller", Steps: []Step{{Name: "on-error", Type: StepTypeErrorWorkflow}}},
		"composite component names nothing": {Name: "caller", Steps: []Step{{Name: "compose", Type: StepTypeComposite,
			Composite: &CompositeConfig{Components: []WorkflowComponent{{Name: "c1", WorkflowName: "published"}, {Name: "c2"}}}}}},
		"composite with no components": {Name: "caller", Steps: []Step{{Name: "compose", Type: StepTypeComposite}}},
		"script-run workflow":          {Name: "caller", Steps: []Step{callWorkflow("call", ScriptRunWorkflowName("inventory"))}},
	}
	for name, def := range cases {
		t.Run(name, func(t *testing.T) {
			w := newBindingWorld(t)
			w.put(t, "published", "1.0.0", "publisher-1")
			w.put(t, "unpublished", "1.0.0", "")
			// A stored copy under a script-run name, even published, is never bound.
			w.put(t, ScriptRunWorkflowName("inventory"), "1.0.0", "publisher-1")
			got, err := ResolveWorkflowBindings(context.Background(), approvalTestTenant, versionOf(def, 1), w.lookup())
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrWorkflowReferenceUnresolved), "got %v", err)
			assert.Nil(t, got)
			if strings.HasPrefix(name, "workflow_path") {
				assert.Contains(t, err.Error(), "workflow_path", "a path call is refused as a path call")
			}
		})
	}
}

func TestResolveWorkflowBindings_RefusalNamesTheCalledWorkflow(t *testing.T) {
	w := newBindingWorld(t)
	w.put(t, "child", "1.0.0", "")
	caller := versionOf(Workflow{Name: "caller", Steps: []Step{callWorkflow("call", "child")}}, 1)
	_, err := ResolveWorkflowBindings(context.Background(), approvalTestTenant, caller, w.lookup())
	require.ErrorIs(t, err, ErrWorkflowReferenceUnresolved)
	assert.Contains(t, err.Error(), `workflow "child" has no published version that verifies`)
}

func TestResolveWorkflowBindings_OtherTenantsVersionDoesNotBind(t *testing.T) {
	w := newBindingWorld(t)
	other := &VersionedWorkflow{Workflow: Workflow{Name: "child", Steps: []Step{{Name: "s", Type: StepTypeTask}}},
		SemanticVersion: SemanticVersion{Major: 1}}
	w.publisher(t, "publisher-1").publish(t, other)
	require.NoError(t, NewWorkflowStore(w.cs, "tenant-b").StoreWorkflow(context.Background(), other))
	caller := versionOf(Workflow{Name: "caller", Steps: []Step{callWorkflow("call", "child")}}, 1)

	_, err := ResolveWorkflowBindings(context.Background(), approvalTestTenant, caller, w.lookup())
	assert.ErrorIs(t, err, ErrWorkflowReferenceUnresolved, "only the workflow's own tenant store is read")
}

func TestResolveWorkflowBindings_NoCallsReadsNothing(t *testing.T) {
	got, err := ResolveWorkflowBindings(context.Background(), approvalTestTenant, publishSample(), WorkflowBindingLookup{})
	require.NoError(t, err)
	assert.Nil(t, got)

	caller := versionOf(Workflow{Name: "caller", Steps: []Step{callWorkflow("call", "child")}}, 1)
	_, err = ResolveWorkflowBindings(context.Background(), approvalTestTenant, caller, WorkflowBindingLookup{})
	assert.ErrorIs(t, err, ErrWorkflowReferenceUnresolved, "a calling version with no store to read fails closed")
}

// verifyCalling publishes caller with signed bindings, stores stored as its bindings and
// verifies it the way a run start does.
func verifyCalling(t *testing.T, caller *VersionedWorkflow, signed, stored []WorkflowBinding) error {
	t.Helper()
	w := newBindingWorld(t)
	w.publisher(t, "publisher-1").publishCalling(t, caller, nil, signed)
	caller.Publication.WorkflowBindings = stored
	return w.verify(context.Background(), approvalTestTenant, caller)
}

func TestVerifyPublication_WorkflowBindings(t *testing.T) {
	hashA := strings.Repeat("aa", 32)
	hashB := strings.Repeat("bb", 32)
	calling := func() *VersionedWorkflow {
		return versionOf(Workflow{Name: "caller", Steps: []Step{callWorkflow("a", "child-a"), callWorkflow("b", "child-b")}}, 1)
	}
	bound := []WorkflowBinding{{Name: "child-a", Version: "1.0.0", ContentHash: hashA}, {Name: "child-b", Version: "2.0.0", ContentHash: hashB}}

	require.NoError(t, verifyCalling(t, calling(), bound, bound), "a version whose every call is bound verifies")

	mutations := map[string][]WorkflowBinding{
		"changed hash":    {{Name: "child-a", Version: "1.0.0", ContentHash: hashB}, bound[1]},
		"changed version": {{Name: "child-a", Version: "1.0.1", ContentHash: hashA}, bound[1]},
		"removed":         bound[:1],
		"added":           append(append([]WorkflowBinding(nil), bound...), WorkflowBinding{Name: "child-c", Version: "1.0.0", ContentHash: hashA}),
		"none":            nil,
	}
	for name, stored := range mutations {
		t.Run("stored binding "+name, func(t *testing.T) {
			err := verifyCalling(t, calling(), bound, stored)
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrPublicationInvalid), "got %v", err)
		})
	}

	t.Run("calling version published without bindings", func(t *testing.T) {
		err := verifyCalling(t, calling(), nil, nil)
		require.ErrorIs(t, err, ErrPublicationInvalid)
		assert.Contains(t, err.Error(), "a called workflow is not bound")
	})
	t.Run("signed bindings that miss a call", func(t *testing.T) {
		err := verifyCalling(t, calling(), bound[:1], bound[:1])
		require.ErrorIs(t, err, ErrPublicationInvalid)
		assert.Contains(t, err.Error(), "a called workflow is not bound")
	})
	t.Run("signed binding of a workflow the version does not call", func(t *testing.T) {
		extra := append(append([]WorkflowBinding(nil), bound...), WorkflowBinding{Name: "child-c", Version: "1.0.0", ContentHash: hashA})
		err := verifyCalling(t, calling(), extra, extra)
		require.ErrorIs(t, err, ErrPublicationInvalid)
		assert.Contains(t, err.Error(), "a called workflow is not bound")
	})
	t.Run("non-calling version without bindings is unchanged", func(t *testing.T) {
		require.NoError(t, verifyCalling(t, publishSample(), nil, nil))
	})
	t.Run("non-calling version with a signed binding", func(t *testing.T) {
		err := verifyCalling(t, publishSample(), bound[:1], bound[:1])
		require.ErrorIs(t, err, ErrPublicationInvalid)
	})
	t.Run("calling by workflow_path never verifies", func(t *testing.T) {
		byPath := versionOf(Workflow{Name: "caller", Steps: []Step{{Name: "call", Type: StepTypeWorkflow,
			WorkflowCall: &WorkflowCallConfig{WorkflowPath: "workflows/child.yaml"}}}}, 1)
		require.ErrorIs(t, verifyCalling(t, byPath, nil, nil), ErrPublicationInvalid)
	})
}

// A version published through ResolveWorkflowBindings verifies, and stops verifying
// when the definition gains a call after it was published (the content hash changes
// too, so this is the second line).
func TestVerifyPublication_ResolvedBindingsVerify(t *testing.T) {
	w := newBindingWorld(t)
	w.put(t, "child", "1.0.0", "publisher-1")
	caller := versionOf(Workflow{Name: "caller", Steps: []Step{callWorkflow("call", "child")}}, 1)
	bindings, err := ResolveWorkflowBindings(context.Background(), approvalTestTenant, caller, w.lookup())
	require.NoError(t, err)
	w.publisher(t, "publisher-1").publishCalling(t, caller, nil, bindings)
	require.NoError(t, w.verify(context.Background(), approvalTestTenant, caller))
	assert.Equal(t, bindings, caller.Publication.WorkflowBindings)
}

// The calls ContainsWorkflowReference sees and the calls a publication must bind come
// from one walk: a definition contains a reference exactly when it has a call to bind or
// a call that cannot be bound.
func TestContainsWorkflowReference_AgreesWithCalledWorkflowNames(t *testing.T) {
	defs := map[string]Workflow{
		"none":       {Name: "x", Steps: []Step{{Name: "t", Type: StepTypeTask}}},
		"everywhere": callingEverywhere(),
		"path":       {Name: "x", Steps: []Step{{Name: "c", Type: StepTypeWorkflow, WorkflowCall: &WorkflowCallConfig{WorkflowPath: "p"}}}},
		"unnamed":    {Name: "x", Steps: []Step{{Name: "c", Type: StepTypeComposite}}},
		"name in config is data": {Name: "x", Steps: []Step{{Name: "t", Type: StepTypeTask,
			Config: map[string]interface{}{"workflow_name": "not-a-call"}}}},
		"workflow-level only": {Name: "x", ErrorWorkflows: []ErrorWorkflowConfig{{WorkflowName: "handler"}}},
	}
	for name, def := range defs {
		t.Run(name, func(t *testing.T) {
			found, err := ContainsWorkflowReference(def)
			require.NoError(t, err)
			names, err := calledWorkflowNames(def)
			assert.Equal(t, found, err != nil || len(names) > 0)
		})
	}
}

// Author data never makes a call, whatever keys it holds: only the places the engine
// reads a called workflow do.
func TestWorkflowCalls_AuthorDataIsNotACall(t *testing.T) {
	asCall := map[string]interface{}{"workflow_name": "not-a-call", "workflow_path": "x.yaml",
		"workflow_call": map[string]interface{}{"workflow_name": "not-a-call"},
		"type":          "workflow"}
	defs := map[string]Workflow{
		"http body": {Steps: []Step{{Name: "h", Type: StepTypeHTTP,
			HTTP: &HTTPConfig{URL: "https://h.example.com/x", Method: "POST", Body: asCall}}}},
		"webhook payload": {Steps: []Step{{Name: "w", Type: StepTypeWebhook,
			Webhook: &WebhookConfig{URL: "https://h.example.com/x", Payload: asCall}}}},
		"notify message": {Steps: []Step{{Name: "n", Type: StepTypeNotify,
			Notify: &NotifyConfig{URL: "https://h.example.com/x", Title: "t", Message: `{"workflow_name":"not-a-call"}`}}}},
		"transform":       {Steps: []Step{{Name: "t", Type: StepTypeTransform, Transform: asCall}}},
		"step config":     {Steps: []Step{{Name: "c", Type: StepTypeTask, Config: asCall}}},
		"workflow vars":   {Variables: asCall, Steps: []Step{{Name: "v", Type: StepTypeTask}}},
		"call parameters": {Steps: []Step{{Name: "p", Type: StepTypeWorkflow, WorkflowCall: &WorkflowCallConfig{WorkflowName: "real", Parameters: asCall}}}},
		"workflow_call on a step that is not a workflow step": {Steps: []Step{{Name: "task", Type: StepTypeTask,
			WorkflowCall: &WorkflowCallConfig{WorkflowName: "not-a-call"}}}},
	}
	for name, def := range defs {
		t.Run(name, func(t *testing.T) {
			names, err := calledWorkflowNames(def)
			require.NoError(t, err)
			assert.NotContains(t, names, "not-a-call")
			found, err := ContainsWorkflowReference(def)
			require.NoError(t, err)
			assert.Equal(t, len(names) > 0, found)
			if name == "call parameters" {
				assert.Equal(t, []string{"real"}, names)
			} else {
				assert.Empty(t, names)
			}
		})
	}
}

func TestResolveWorkflowBindings_DeprecatedVersionIsNotBound(t *testing.T) {
	w := newBindingWorld(t)
	v100 := w.put(t, "child", "1.0.0", "publisher-1")
	v200 := w.put(t, "child", "2.0.0", "publisher-1")
	v200.Deprecated = true
	require.NoError(t, w.store.StoreWorkflow(context.Background(), v200))
	caller := versionOf(Workflow{Name: "caller", Steps: []Step{callWorkflow("call", "child")}}, 1)

	got, err := ResolveWorkflowBindings(context.Background(), approvalTestTenant, caller, w.lookup())
	require.NoError(t, err)
	assert.Equal(t, []WorkflowBinding{bindingOf(t, v100)}, got, "the deprecated 2.0.0 is not bound")

	v100.Deprecated = true
	require.NoError(t, w.store.StoreWorkflow(context.Background(), v100))
	_, err = ResolveWorkflowBindings(context.Background(), approvalTestTenant, caller, w.lookup())
	assert.ErrorIs(t, err, ErrWorkflowReferenceUnresolved, "only deprecated versions: nothing to bind")
}

// callingN calls n distinct workflows.
func callingN(n int) *VersionedWorkflow {
	steps := make([]Step, 0, n)
	for i := 0; i < n; i++ {
		steps = append(steps, callWorkflow(fmt.Sprintf("call-%d", i), fmt.Sprintf("child-%03d", i)))
	}
	return versionOf(Workflow{Name: "caller", Steps: steps}, 1)
}

// A version calling more than MaxBoundWorkflowCalls distinct workflows is refused
// before any store read: the lookup here has no store, which the limit itself reports.
func TestResolveWorkflowBindings_RefusesTooManyCalledWorkflows(t *testing.T) {
	assert.Equal(t, 64, MaxBoundWorkflowCalls)
	_, err := ResolveWorkflowBindings(context.Background(), approvalTestTenant, callingN(MaxBoundWorkflowCalls+1), WorkflowBindingLookup{})
	require.ErrorIs(t, err, ErrWorkflowReferenceUnresolved)
	assert.Contains(t, err.Error(), "more than the 64 a publication binds")

	w := newBindingWorld(t)
	w.put(t, "child-000", "1.0.0", "publisher-1")
	var reads int
	lookup := WorkflowBindingLookup{ConfigStore: w.cs,
		Verify: func(context.Context, string, *VersionedWorkflow) error { reads++; return nil }}
	_, err = ResolveWorkflowBindings(context.Background(), approvalTestTenant, callingN(MaxBoundWorkflowCalls+1), lookup)
	require.ErrorIs(t, err, ErrWorkflowReferenceUnresolved)
	assert.Zero(t, reads)

	_, err = ResolveWorkflowBindings(context.Background(), approvalTestTenant, callingN(MaxBoundWorkflowCalls), WorkflowBindingLookup{})
	require.ErrorIs(t, err, ErrWorkflowReferenceUnresolved)
	assert.NotContains(t, err.Error(), "more than", "at the limit the store is read")
}

// A definition nested past the walk's bound is not inspected: ContainsWorkflowReference
// fails (its callers count that as a call) and publishing refuses it as unresolved.
func TestWorkflowCalls_DefinitionTooDeepFailsClosed(t *testing.T) {
	inner := callWorkflow("call", "child")
	for i := 0; i < maxDefinitionWalkDepth; i++ {
		inner = Step{Name: fmt.Sprintf("level-%d", i), Type: StepTypeSequential, Steps: []Step{inner}}
	}
	deep := Workflow{Name: "deep", Steps: []Step{inner}}

	_, err := ContainsWorkflowReference(deep)
	require.ErrorIs(t, err, errDefinitionTooDeep)

	_, err = ResolveWorkflowBindings(context.Background(), approvalTestTenant, versionOf(deep, 1), WorkflowBindingLookup{})
	require.ErrorIs(t, err, ErrWorkflowReferenceUnresolved)
	assert.ErrorIs(t, err, errDefinitionTooDeep)
}

// stepContainers is a container shape no definition type has today: walkSteps must
// reach a Step through each of these typed paths, and never through an interface.
type stepContainers struct {
	ByName   map[string]Step
	Fixed    [1]Step
	Ptr      *Step
	PtrSlice []*Step
	Nested   map[string][]Step
	Data     interface{}
	hidden   Step
}

// A step container added later cannot hide a call, and author data cannot create one.
func TestWalkSteps_ReachesStepsThroughEveryTypedContainer(t *testing.T) {
	ptr := callWorkflow("ptr", "via-pointer")
	v := stepContainers{
		ByName:   map[string]Step{"b": callWorkflow("map-b", "via-map-b"), "a": callWorkflow("map-a", "via-map-a")},
		Fixed:    [1]Step{callWorkflow("array", "via-array")},
		Ptr:      &ptr,
		PtrSlice: []*Step{nil, &ptr},
		Nested:   map[string][]Step{"x": {callWorkflow("nested", "via-nested-map")}},
		Data:     callWorkflow("data", "via-interface"),
		hidden:   callWorkflow("hidden", "via-unexported"),
	}
	var names []string
	require.NoError(t, walkSteps(reflect.ValueOf(v), 0, func(s Step) {
		for _, c := range stepCalls(s) {
			names = append(names, c.name)
		}
	}))
	assert.Equal(t, []string{"via-map-a", "via-map-b", "via-array", "via-pointer", "via-pointer", "via-nested-map"}, names,
		"every typed path is walked, map entries in key order; an interface value and an unexported field are not")
}

// TestResolveWorkflowBindings_BindsTheCalledVersionsOwnBindings: a binding of a version
// that calls workflows carries the hash of that version's own workflow bindings; a binding
// of a version that calls none carries no bindings hash.
func TestResolveWorkflowBindings_BindsTheCalledVersionsOwnBindings(t *testing.T) {
	w := newBindingWorld(t)
	leaf := w.put(t, "leaf", "1.0.0", "publisher-1")
	middle := versionOf(Workflow{Name: "middle", Steps: []Step{callWorkflow("call-leaf", "leaf")}}, 1)
	middleBindings, err := ResolveWorkflowBindings(context.Background(), approvalTestTenant, middle, w.lookup())
	require.NoError(t, err)
	require.Equal(t, []WorkflowBinding{bindingOf(t, leaf)}, middleBindings)
	assert.Empty(t, middleBindings[0].BindingsHash, "a version that calls nothing has no bindings hash")
	w.publisher(t, "publisher-1").publishCalling(t, middle, nil, middleBindings)
	require.NoError(t, w.store.StoreWorkflow(context.Background(), middle))

	top := versionOf(Workflow{Name: "top", Steps: []Step{callWorkflow("call-middle", "middle"), callWorkflow("call-leaf", "leaf")}}, 1)
	got, err := ResolveWorkflowBindings(context.Background(), approvalTestTenant, top, w.lookup())
	require.NoError(t, err)
	want, err := operatorpayload.WorkflowBindingsHash(middleBindings)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, bindingOf(t, leaf), got[0])
	assert.Equal(t, "middle", got[1].Name)
	assert.Equal(t, want, got[1].BindingsHash, "the binding fixes the called version's own bindings")
	assert.NotEmpty(t, got[1].BindingsHash)
	require.NoError(t, verifyCalling(t, top, got, got), "the bindings hash is signed with the rest")
	altered := slices.Clone(got)
	altered[1].BindingsHash = strings.Repeat("cd", 32)
	assert.Error(t, verifyCalling(t, top, got, altered), "a stored bindings hash that is not the signed one does not verify")
}
