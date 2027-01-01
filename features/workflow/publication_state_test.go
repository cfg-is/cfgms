// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package workflow

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// PublicationStateOf says why a published version does not verify and which called
// workflows to publish first, bottom up. These tests use a real workflow store and
// publications signed by real keys (bindingWorld).

// putCalling stores name@1.0.0 calling each of callees, published by signer with
// bindings (nil: as a publication made before publications bound the workflows they call).
func (w *bindingWorld) putCalling(t *testing.T, name, signer string, bindings []WorkflowBinding, callees ...string) *VersionedWorkflow {
	t.Helper()
	steps := make([]Step, 0, len(callees))
	for _, c := range callees {
		steps = append(steps, callWorkflow("call-"+c, c))
	}
	vw := versionOf(Workflow{Name: name, Version: "1.0.0", Steps: steps}, 1)
	w.publisher(t, signer).publishCalling(t, vw, nil, bindings)
	require.NoError(t, w.store.StoreWorkflow(context.Background(), vw))
	return vw
}

// resolved is the bindings a publication of vw would sign now.
func (w *bindingWorld) resolved(t *testing.T, vw *VersionedWorkflow) []WorkflowBinding {
	t.Helper()
	b, err := ResolveWorkflowBindings(context.Background(), approvalTestTenant, vw, w.lookup())
	require.NoError(t, err)
	return b
}

func (w *bindingWorld) stateOf(vw *VersionedWorkflow) *PublicationState {
	return PublicationStateOf(context.Background(), approvalTestTenant, vw, w.lookup())
}

func TestPublicationStateOf_VerifiesAndUnpublished(t *testing.T) {
	w := newBindingWorld(t)
	leaf := w.put(t, "leaf", "1.0.0", "p1")
	assert.Equal(t, &PublicationState{Verifies: true}, w.stateOf(leaf))
	assert.Nil(t, w.stateOf(w.put(t, "draft", "1.0.0", "")), "a version with no publication has no state")
	top := versionOf(Workflow{Name: "top", Steps: []Step{callWorkflow("call", "leaf")}}, 1)
	w.publisher(t, "p1").publishCalling(t, top, nil, w.resolved(t, top))
	assert.Equal(t, &PublicationState{Verifies: true}, w.stateOf(top), "a bound caller whose bound versions hold verifies")
}

// A calling version published before publications bound the workflows they call names
// the called workflows that have no published version that verifies now; when each has
// one, only the caller must be published again.
func TestPublicationStateOf_CallsNotBound(t *testing.T) {
	w := newBindingWorld(t)
	w.put(t, "leaf", "1.0.0", "p1")
	caller := w.putCalling(t, "caller", "p1", nil, "leaf")
	got := w.stateOf(caller)
	require.NotNil(t, got)
	assert.False(t, got.Verifies)
	assert.Equal(t, PublicationReasonCallsNotBound, got.Reason)
	assert.Empty(t, got.PublishFirst, "the leaf verifies: only the caller is published again")
	assert.Equal(t, "This version's publication does not bind the workflows it calls (for example, it was published before publications signed the workflows they call). Publish this version again.", got.Message)

	middle := w.putCalling(t, "middle", "p1", nil, "leaf")
	require.NotNil(t, middle.Publication)
	top := w.putCalling(t, "top", "p1", nil, "middle", "leaf")
	got = w.stateOf(top)
	assert.Equal(t, PublicationReasonCallsNotBound, got.Reason)
	assert.Equal(t, []CalledVersion{{Name: "middle"}}, got.PublishFirst, "middle has no version that verifies; the leaf does")
	assert.Contains(t, got.Message, "Publish middle first (it has no published version that verifies now), then publish this version again.")
}

// A binding of a called version that calls workflows, signed with no bindings hash, names
// that called version; a called version published again, binding other versions, names
// it too. In both the called version verifies, so only the caller is published again.
func TestPublicationStateOf_CalledBindings(t *testing.T) {
	w := newBindingWorld(t)
	w.put(t, "leaf", "1.0.0", "p1")
	middle := versionOf(Workflow{Name: "middle", Version: "1.0.0", Steps: []Step{callWorkflow("call-leaf", "leaf")}}, 1)
	w.publisher(t, "p1").publishCalling(t, middle, nil, w.resolved(t, middle))
	require.NoError(t, w.store.StoreWorkflow(context.Background(), middle))

	noHash := bindingOf(t, middle)
	top := w.putCalling(t, "top", "p1", []WorkflowBinding{noHash}, "middle")
	got := w.stateOf(top)
	assert.Equal(t, PublicationReasonCalledBindingsHashMissing, got.Reason)
	assert.Equal(t, &CalledVersion{Name: "middle", Version: "1.0.0"}, got.Called)
	assert.Empty(t, got.PublishFirst)
	assert.Contains(t, got.Message, "(middle version 1.0.0)")
	assert.Contains(t, got.Message, "Publish this version again.")

	other := w.putCalling(t, "other", "p1", w.resolved(t, versionOf(Workflow{Name: "other", Version: "1.0.0",
		Steps: []Step{callWorkflow("call-middle", "middle")}}, 1)), "middle")
	require.NoError(t, w.verify(context.Background(), approvalTestTenant, other))
	w.put(t, "leaf", "2.0.0", "p1")
	w.publisher(t, "p1").publishCalling(t, middle, nil, w.resolved(t, middle))
	require.NoError(t, w.store.StoreWorkflow(context.Background(), middle))
	got = w.stateOf(other)
	assert.Equal(t, PublicationReasonCalledBindingsChanged, got.Reason)
	assert.Equal(t, &CalledVersion{Name: "middle", Version: "1.0.0"}, got.Called)
	assert.Contains(t, got.Message, "was published again since")
}

// A bound version two levels down whose publication stops verifying names it, and the
// order to publish: it, then the version between, then the caller.
func TestPublicationStateOf_NestedCalledNotVerified(t *testing.T) {
	w := newBindingWorld(t)
	w.put(t, "leaf", "1.0.0", "leaf-signer")
	middle := versionOf(Workflow{Name: "middle", Version: "1.0.0", Steps: []Step{callWorkflow("call-leaf", "leaf")}}, 1)
	w.publisher(t, "p1").publishCalling(t, middle, nil, w.resolved(t, middle))
	require.NoError(t, w.store.StoreWorkflow(context.Background(), middle))
	top := versionOf(Workflow{Name: "top", Version: "1.0.0", Steps: []Step{callWorkflow("call-middle", "middle")}}, 1)
	w.publisher(t, "p1").publishCalling(t, top, nil, w.resolved(t, top))
	require.True(t, w.stateOf(top).Verifies)

	w.revoked["leaf-signer"] = time.Now().Add(time.Hour)
	got := w.stateOf(top)
	assert.Equal(t, PublicationReasonCalledNotVerified, got.Reason)
	assert.Equal(t, &CalledVersion{Name: "leaf", Version: "1.0.0"}, got.Called)
	assert.Equal(t, []CalledVersion{{Name: "leaf", Version: "1.0.0"}, {Name: "middle", Version: "1.0.0"}}, got.PublishFirst)
	assert.Contains(t, got.Message, "Publish leaf (bound at 1.0.0), then middle (bound at 1.0.0) first, in that order; then publish this version again.")

	err := VerifyBoundWorkflows(context.Background(), approvalTestTenant, top, w.lookup())
	assert.ErrorIs(t, err, ErrBoundWorkflowNotVerified, "the walk still refuses with the sentinel callers match")

	bare := got.WithoutNames()
	assert.Equal(t, PublicationReasonCalledNotVerified, bare.Reason)
	assert.Nil(t, bare.Called)
	assert.Empty(t, bare.PublishFirst)
	assert.NotContains(t, bare.Message, "leaf")
	assert.NotContains(t, bare.Message, "middle")
}

// A called version whose publication could not be checked (its signer's revocation
// record could not be read) is unavailable, not called_not_verified, both in the bound
// walk and among the called workflows of a version that does not bind them; the walk
// still refuses, and a publication binds no older version in its place.
func TestPublicationStateOf_CalledCheckUnavailable(t *testing.T) {
	w := newBindingWorld(t)
	w.put(t, "leaf", "1.0.0", "leaf-signer")
	top := versionOf(Workflow{Name: "top", Version: "1.0.0", Steps: []Step{callWorkflow("call-leaf", "leaf")}}, 1)
	w.publisher(t, "p1").publishCalling(t, top, nil, w.resolved(t, top))
	legacy := w.putCalling(t, "legacy", "p1", nil, "leaf")

	lookup := w.lookup()
	lookup.Verify = func(ctx context.Context, tenantID string, vw *VersionedWorkflow) error {
		if vw.Name != "leaf" {
			return w.verify(ctx, tenantID, vw)
		}
		return VerifyPublication(ctx, tenantID, vw,
			func(_ context.Context, id string) (PublicationSigner, error) { return w.publishers[id], nil },
			func(context.Context, string) (time.Time, bool, error) {
				return time.Time{}, false, errors.New("revocation records unreadable")
			})
	}
	got := PublicationStateOf(context.Background(), approvalTestTenant, top, lookup)
	require.NotNil(t, got)
	assert.Equal(t, PublicationReasonUnavailable, got.Reason)
	assert.Nil(t, got.Called)
	assert.Empty(t, got.PublishFirst)
	err := VerifyBoundWorkflows(context.Background(), approvalTestTenant, top, lookup)
	assert.ErrorIs(t, err, ErrBoundWorkflowNotVerified, "the walk still refuses with the sentinel callers match")
	assert.ErrorIs(t, err, ErrBoundWorkflowsUnavailable, "and says that the check could not be made")

	got = PublicationStateOf(context.Background(), approvalTestTenant, legacy, lookup)
	require.NotNil(t, got)
	assert.Equal(t, PublicationReasonUnavailable, got.Reason, "whether leaf has a version that verifies is not known")
	_, err = UnpublishedCalls(context.Background(), approvalTestTenant, legacy, lookup)
	assert.ErrorIs(t, err, ErrBoundWorkflowsUnavailable)

	w.put(t, "leaf", "2.0.0", "leaf-signer")
	unchecked := lookup.Verify
	lookup.Verify = func(ctx context.Context, tenantID string, vw *VersionedWorkflow) error {
		if vw.Name == "leaf" && vw.Version == "1.0.0" {
			return w.verify(ctx, tenantID, vw)
		}
		return unchecked(ctx, tenantID, vw)
	}
	_, err = ResolveWorkflowBindings(context.Background(), approvalTestTenant, top, lookup)
	var notChecked *UncheckedVersionError
	require.ErrorAs(t, err, &notChecked)
	assert.Equal(t, "leaf 2.0.0", notChecked.Name+" "+notChecked.Version)
	assert.ErrorIs(t, err, ErrPublicationCheckUnavailable, "1.0.0 verifies, but whether 2.0.0 does is not known")
	assert.NotErrorIs(t, err, ErrWorkflowReferenceUnresolved)
}

func TestPublicationStateOf_RevokedAndNotVerified(t *testing.T) {
	w := newBindingWorld(t)
	vw := w.put(t, "leaf", "1.0.0", "p1")
	w.revoked["p1"] = time.Now().Add(time.Hour)
	assert.Equal(t, PublicationReasonRevoked, w.stateOf(vw).Reason)
	delete(w.revoked, "p1")
	delete(w.publishers, "p1")
	got := w.stateOf(vw)
	assert.Equal(t, PublicationReasonNotVerified, got.Reason, "the signer account is gone")
	assert.False(t, got.Verifies)
}

// Without names, a revocation is not told to another tenant: revoked reads not_verified,
// with the generic sentence; every other reason is kept.
func TestPublicationState_WithoutNamesHidesRevocation(t *testing.T) {
	revoked := newFailedState(PublicationReasonRevoked, nil, nil)
	got := revoked.WithoutNames()
	assert.Equal(t, PublicationReasonNotVerified, got.Reason)
	assert.Equal(t, newFailedState(PublicationReasonNotVerified, nil, nil).Message, got.Message)
	assert.NotContains(t, got.Message, "revoked")
	assert.Equal(t, PublicationReasonRevoked, revoked.Reason, "the named state is unchanged")

	called := newFailedState(PublicationReasonCalledNotVerified, &CalledVersion{Name: "leaf", Version: "1.0.0"},
		[]CalledVersion{{Name: "leaf", Version: "1.0.0"}})
	assert.Equal(t, PublicationReasonCalledNotVerified, called.WithoutNames().Reason)
}

// UnpublishedCalls checks at most the newest MaxCheckedCallVersions versions of a called
// workflow: a name with more versions, none of the checked ones verifying, is not named,
// and no older version is verified.
func TestUnpublishedCalls_ChecksTheNewestVersionsOnly(t *testing.T) {
	t.Parallel()
	w := newBindingWorld(t)
	for i := 0; i < MaxCheckedCallVersions; i++ {
		w.put(t, "few", fmt.Sprintf("1.%d.0", i), "")
	}
	for i := 0; i <= MaxCheckedCallVersions+3; i++ {
		w.put(t, "many", fmt.Sprintf("1.%d.0", i), "p1")
	}
	w.revoked["p1"] = time.Now().Add(time.Hour) // no version of many verifies
	caller := versionOf(Workflow{Name: "caller", Steps: []Step{callWorkflow("a", "few"), callWorkflow("b", "many")}}, 1)

	verified := map[string]int{}
	lookup := w.lookup()
	lookup.Verify = func(ctx context.Context, tenantID string, vw *VersionedWorkflow) error {
		verified[vw.Name]++
		return w.verify(ctx, tenantID, vw)
	}
	got, err := UnpublishedCalls(context.Background(), approvalTestTenant, caller, lookup)
	require.NoError(t, err)
	assert.Equal(t, []CalledVersion{{Name: "few"}}, got, "few has no published version; many has more versions than are checked")
	assert.Equal(t, MaxCheckedCallVersions, verified["many"])
}

// UnboundCallsState names the called workflows to publish first for a draft that calls
// workflows and for a version published before publications bound them.
func TestUnboundCallsState(t *testing.T) {
	w := newBindingWorld(t)
	draft := versionOf(Workflow{Name: "draft", Steps: []Step{callWorkflow("call", "missing")}}, 1)
	got := UnboundCallsState(context.Background(), approvalTestTenant, draft, w.lookup())
	assert.Equal(t, PublicationReasonNotPublished, got.Reason)
	assert.Equal(t, []CalledVersion{{Name: "missing"}}, got.PublishFirst)
	assert.Contains(t, got.Message, "then publish this version.")
}

// TestPublicationState_PublishFirstSentence: one workflow to publish first reads as one;
// several are listed, in order where there is one.
func TestPublicationState_PublishFirstSentence(t *testing.T) {
	leaf, mid := CalledVersion{Name: "leaf", Version: "1.0.0"}, CalledVersion{Name: "mid", Version: "2.0.0"}
	for want, state := range map[string]*PublicationState{
		"Publish leaf (bound at 1.0.0) first; then publish this version again.": newFailedState(
			PublicationReasonCalledNotVerified, &leaf, []CalledVersion{leaf}),
		"Publish leaf (bound at 1.0.0), then mid (bound at 2.0.0) first, in that order; then publish this version again.": newFailedState(
			PublicationReasonCalledNotVerified, &leaf, []CalledVersion{leaf, mid}),
		"Publish a first (it has no published version that verifies now), then publish this version.": NotPublishedState(
			[]CalledVersion{{Name: "a"}}),
		"Publish a, b first (each has no published version that verifies now), then publish this version.": NotPublishedState(
			[]CalledVersion{{Name: "a"}, {Name: "b"}}),
	} {
		assert.True(t, strings.HasSuffix(state.Message, want), "%q does not end with %q", state.Message, want)
	}
}
