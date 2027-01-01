// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package workflow

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces"
)

// CallersStoppedByPublish names the published callers a publish stops before it happens.
// These tests use a real workflow store and publications signed by real keys
// (bindingWorld).

// publishedCalling stores name@version calling each of callees, published by signer with
// the bindings a publication would sign now.
func (w *bindingWorld) publishedCalling(t *testing.T, name, version, signer string, callees ...string) *VersionedWorkflow {
	t.Helper()
	sv, err := ParseSemanticVersion(version)
	require.NoError(t, err)
	steps := make([]Step, 0, len(callees))
	for _, c := range callees {
		steps = append(steps, callWorkflow("call-"+c, c))
	}
	vw := &VersionedWorkflow{Workflow: Workflow{Name: name, Version: version, Steps: steps}, SemanticVersion: *sv}
	w.publisher(t, signer).publishCalling(t, vw, nil, w.resolved(t, vw))
	require.NoError(t, w.store.StoreWorkflow(context.Background(), vw))
	return vw
}

// stoppedBy is the callers a publish of vw, binding what it would bind now, stops.
func (w *bindingWorld) stoppedBy(t *testing.T, vw *VersionedWorkflow) []StoppedCaller {
	t.Helper()
	got, err := CallersStoppedByPublish(context.Background(), approvalTestTenant, vw, w.resolved(t, vw), w.lookup())
	require.NoError(t, err)
	return got
}

// childWithNewerLeaf is a world where child@1.0.0 binds leaf@1.0.0 and a newer leaf has
// been published since, so publishing child again changes its bindings.
func childWithNewerLeaf(t *testing.T) (*bindingWorld, *VersionedWorkflow) {
	t.Helper()
	w := newBindingWorld(t)
	w.put(t, "leaf", "1.0.0", "p1")
	return w, w.publishedCalling(t, "child", "1.0.0", "p1", "leaf")
}

func TestCallersStoppedByPublish_ChainInPublishOrder(t *testing.T) {
	w, child := childWithNewerLeaf(t)
	w.publishedCalling(t, "z-middle", "1.0.0", "p1", "child")
	w.publishedCalling(t, "b-top", "1.0.0", "p1", "z-middle")
	w.publishedCalling(t, "a-direct", "1.0.0", "p1", "child")
	w.publishedCalling(t, "leaf-only", "1.0.0", "p1", "leaf")
	w.put(t, "leaf", "2.0.0", "p1")

	assert.Equal(t, []StoppedCaller{
		{Name: "a-direct", Version: "1.0.0"},
		{Name: "z-middle", Version: "1.0.0"},
		{Name: "b-top", Version: "1.0.0"},
	}, w.stoppedBy(t, child), "called versions before their callers; a caller of the leaf alone is not stopped")
}

// A caller published again binds the highest version of a name it calls, so every
// stopped version of that name comes before it, not only the one it binds now.
func TestCallersStoppedByPublish_EveryVersionOfACalledNameFirst(t *testing.T) {
	w, child := childWithNewerLeaf(t)
	w.publishedCalling(t, "z-mid", "1.0.0", "p1", "child")
	w.publishedCalling(t, "a-top", "1.0.0", "p1", "z-mid")
	w.publishedCalling(t, "z-mid", "2.0.0", "p1", "child")
	w.put(t, "leaf", "2.0.0", "p1")

	assert.Equal(t, []StoppedCaller{
		{Name: "z-mid", Version: "1.0.0"},
		{Name: "z-mid", Version: "2.0.0"},
		{Name: "a-top", Version: "1.0.0"},
	}, w.stoppedBy(t, child))
}

// Names that call each other across versions still list each version once. A publication
// binds the highest published version, so ping@2.0.0 is deprecated while pong@2.0.0 is
// published, which leaves pong@2.0.0 binding ping@1.0.0 and ping@2.0.0 binding
// pong@1.0.0.
func TestCallersStoppedByPublish_CycleOfNamesEnds(t *testing.T) {
	w, child := childWithNewerLeaf(t)
	w.publishedCalling(t, "ping", "1.0.0", "p1", "child")
	w.publishedCalling(t, "pong", "1.0.0", "p1", "child")
	ping2 := w.publishedCalling(t, "ping", "2.0.0", "p1", "pong")
	require.NoError(t, w.store.DeprecateWorkflow(context.Background(), "ping", ping2.SemanticVersion, "superseded by pong 2.0.0"))
	w.publishedCalling(t, "pong", "2.0.0", "p1", "ping")
	w.put(t, "leaf", "2.0.0", "p1")

	assert.ElementsMatch(t, []StoppedCaller{
		{Name: "ping", Version: "1.0.0"}, {Name: "ping", Version: "2.0.0"},
		{Name: "pong", Version: "1.0.0"}, {Name: "pong", Version: "2.0.0"},
	}, w.stoppedBy(t, child))
}

// Every published version of a caller counts, a deprecated one too: it still starts.
func TestCallersStoppedByPublish_EveryVersionOfACallerDeprecatedToo(t *testing.T) {
	w, child := childWithNewerLeaf(t)
	old := w.publishedCalling(t, "caller", "1.0.0", "p1", "child")
	w.publishedCalling(t, "caller", "1.1.0", "p1", "child")
	require.NoError(t, w.store.DeprecateWorkflow(context.Background(), "caller", old.SemanticVersion, "old"))
	w.put(t, "leaf", "2.0.0", "p1")

	assert.Equal(t, []StoppedCaller{{Name: "caller", Version: "1.0.0"}, {Name: "caller", Version: "1.1.0"}},
		w.stoppedBy(t, child))
}

func TestCallersStoppedByPublish_CallerOfAnotherVersionNotListed(t *testing.T) {
	t.Parallel()
	w, _ := childWithNewerLeaf(t)
	w.publishedCalling(t, "old-caller", "1.0.0", "p1", "child")
	child2 := w.publishedCalling(t, "child", "2.0.0", "p1", "leaf")
	w.publishedCalling(t, "new-caller", "1.0.0", "p1", "child")
	w.put(t, "leaf", "2.0.0", "p1")

	assert.Equal(t, []StoppedCaller{{Name: "new-caller", Version: "1.0.0"}}, w.stoppedBy(t, child2))
}

// Unchanged bindings and a first publish stop nothing: nothing is read or verified, so a
// lookup with no store answers too.
func TestCallersStoppedByPublish_NothingToStopReadsNothing(t *testing.T) {
	w, child := childWithNewerLeaf(t)
	w.publishedCalling(t, "caller", "1.0.0", "p1", "child")

	got, err := CallersStoppedByPublish(context.Background(), approvalTestTenant, child, w.resolved(t, child), WorkflowBindingLookup{})
	require.NoError(t, err)
	assert.Empty(t, got, "the same bindings")

	draft := versionOf(Workflow{Name: "draft", Version: "1.0.0", Steps: []Step{callWorkflow("call", "leaf")}}, 1)
	got, err = CallersStoppedByPublish(context.Background(), approvalTestTenant, draft, w.resolved(t, draft), WorkflowBindingLookup{})
	require.NoError(t, err)
	assert.Empty(t, got, "a first publish: nothing can bind a version with no publication")
}

func TestCallersStoppedByPublish_AlreadyFailingCallerNotListed(t *testing.T) {
	w, child := childWithNewerLeaf(t)
	w.publishedCalling(t, "failing", "1.0.0", "gone", "child")
	w.publishedCalling(t, "above-failing", "1.0.0", "p1", "failing")
	w.publishedCalling(t, "holds", "1.0.0", "p1", "child")
	w.revoked["gone"] = time.Now().Add(time.Hour)
	w.put(t, "leaf", "2.0.0", "p1")

	assert.Equal(t, []StoppedCaller{{Name: "holds", Version: "1.0.0"}}, w.stoppedBy(t, child))
}

// Bindings resolve in the publishing tenant: another tenant's workflows are not read,
// even by a verifier that would accept them.
func TestCallersStoppedByPublish_OtherTenantsCallerNotListed(t *testing.T) {
	w, child := childWithNewerLeaf(t)
	caller := w.publishedCalling(t, "caller", "1.0.0", "p1", "child")
	other := NewWorkflowStore(w.cs, "another-tenant")
	other2 := *caller
	other2.Name = "their-caller"
	require.NoError(t, other.StoreWorkflow(context.Background(), &other2))
	w.put(t, "leaf", "2.0.0", "p1")
	lookup := WorkflowBindingLookup{ConfigStore: w.cs,
		Verify: func(context.Context, string, *VersionedWorkflow) error { return nil }}

	got, err := CallersStoppedByPublish(context.Background(), approvalTestTenant, child, w.resolved(t, child), lookup)
	require.NoError(t, err)
	assert.Equal(t, []StoppedCaller{{Name: "caller", Version: "1.0.0"}}, got)
}

func TestCallersStoppedByPublish_CheckThatCannotBeMadeIsAnError(t *testing.T) {
	t.Parallel()
	w, child := childWithNewerLeaf(t)
	w.publishedCalling(t, "caller", "1.0.0", "p1", "child")
	w.put(t, "leaf", "2.0.0", "p1")
	bindings := w.resolved(t, child)

	unchecked := WorkflowBindingLookup{ConfigStore: w.cs,
		Verify: func(context.Context, string, *VersionedWorkflow) error { return ErrPublicationCheckUnavailable }}
	got, err := CallersStoppedByPublish(context.Background(), approvalTestTenant, child, bindings, unchecked)
	assert.Equal(t, ErrBoundWorkflowsUnavailable, err, "the bare error: it names no stored version")
	assert.Empty(t, got)

	// A done context stops the checks, even over a store that does not notice it.
	done, cancel := context.WithCancel(context.Background())
	cancel()
	got, err = CallersStoppedByPublish(done, approvalTestTenant, child, bindings, w.lookup())
	assert.Equal(t, ErrBoundWorkflowsUnavailable, err)
	assert.Empty(t, got)

	// A store whose root is gone fails its reads.
	root := t.TempDir()
	storage, err := interfaces.CreateOSSStorageManager(root, "file:stopped-callers-read-error?mode=memory")
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, storage.Close()) })
	require.NoError(t, os.RemoveAll(root))
	got, err = CallersStoppedByPublish(context.Background(), approvalTestTenant, child, bindings,
		WorkflowBindingLookup{ConfigStore: storage.GetConfigStore(), Verify: w.verify})
	assert.ErrorIs(t, err, ErrBoundWorkflowsUnavailable)
	assert.Empty(t, got)
}
