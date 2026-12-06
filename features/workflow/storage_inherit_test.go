// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/tenant"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

func inheritFixture(t *testing.T) (cfgconfig.ConfigStore, *tenant.Manager) {
	t.Helper()
	sm := pkgtesting.SetupTestStorage(t)
	m := tenant.NewManager(sm.GetTenantStore(), nil)
	ctx := context.Background()
	_, err := m.CreateTenant(ctx, &tenant.TenantRequest{ID: "root", Name: "root"})
	require.NoError(t, err)
	for _, r := range []tenant.TenantRequest{
		{ID: "msp", Name: "msp", ParentID: "root"},
		{ID: "client-1", Name: "client-1", ParentID: "msp"},
		{ID: "client-2", Name: "client-2", ParentID: "msp"},
		{ID: "site-a", Name: "site-a", ParentID: "client-1"},
	} {
		r := r
		_, err := m.CreateTenant(ctx, &r)
		require.NoError(t, err)
	}
	return sm.GetConfigStore(), m
}

func seedInheritWorkflow(t *testing.T, cs cfgconfig.ConfigStore, tenantID, name string, v SemanticVersion, steps ...Step) {
	t.Helper()
	require.NoError(t, NewWorkflowStore(cs, tenantID).StoreWorkflow(context.Background(), &VersionedWorkflow{
		Workflow:        Workflow{Name: name, Steps: steps},
		SemanticVersion: v,
	}))
}

func inheritChain(t *testing.T, m *tenant.Manager, run, ceiling string) []string {
	t.Helper()
	c, err := tenant.LibraryChain(context.Background(), m, run, ceiling)
	require.NoError(t, err)
	return c
}

var v100 = SemanticVersion{Major: 1}

func TestResolveInherited_ParentFoundWithOwner(t *testing.T) {
	cs, m := inheritFixture(t)
	seedInheritWorkflow(t, cs, "msp", "shared", v100)
	wf, owner, err := ResolveInherited(context.Background(), cs, inheritChain(t, m, "client-1", "msp"), "shared", "1.0.0")
	require.NoError(t, err)
	assert.Equal(t, "shared", wf.Name)
	assert.Equal(t, "msp", owner)
}

func TestResolveInherited_SiblingNeverFound(t *testing.T) {
	cs, m := inheritFixture(t)
	seedInheritWorkflow(t, cs, "client-2", "only-c2", v100)
	_, _, err := ResolveInherited(context.Background(), cs, inheritChain(t, m, "client-1", "msp"), "only-c2", "1.0.0")
	assert.ErrorIs(t, err, ErrWorkflowNotFound)
}

func TestResolveInherited_CeilingAndDescendant(t *testing.T) {
	cs, m := inheritFixture(t)
	seedInheritWorkflow(t, cs, "root", "root-only", v100)
	seedInheritWorkflow(t, cs, "site-a", "deep", v100)
	ctx := context.Background()
	chain := inheritChain(t, m, "client-1", "msp")

	_, _, err := ResolveInherited(ctx, cs, chain, "root-only", "1.0.0")
	assert.ErrorIs(t, err, ErrWorkflowNotFound)
	_, _, err = ResolveInherited(ctx, cs, chain, "deep", "1.0.0")
	assert.ErrorIs(t, err, ErrWorkflowNotFound)

	_, owner, err := ResolveInherited(ctx, cs, inheritChain(t, m, "client-1", "root"), "root-only", "1.0.0")
	require.NoError(t, err)
	assert.Equal(t, "root", owner)
}

func TestResolveInherited_NearestWinsWithOwnOwner(t *testing.T) {
	cs, m := inheritFixture(t)
	seedInheritWorkflow(t, cs, "msp", "clash", v100)
	seedInheritWorkflow(t, cs, "client-1", "clash", v100)
	_, owner, err := ResolveInherited(context.Background(), cs, inheritChain(t, m, "site-a", "msp"), "clash", "1.0.0")
	require.NoError(t, err)
	assert.Equal(t, "client-1", owner)
}

func TestResolveInherited_EmptyVersionRefused(t *testing.T) {
	cs, m := inheritFixture(t)
	seedInheritWorkflow(t, cs, "msp", "shared", v100)
	_, _, err := ResolveInherited(context.Background(), cs, inheritChain(t, m, "client-1", "msp"), "shared", "")
	assert.ErrorIs(t, err, ErrWorkflowVersionRequired)
}

func TestResolveInherited_HierarchyErrorFailsCall(t *testing.T) {
	cs, m := inheritFixture(t)
	seedInheritWorkflow(t, cs, "client-1", "local", v100)
	_, err := tenant.LibraryChain(context.Background(), m, "ghost", "msp")
	require.Error(t, err)
	// The failed chain is what the caller would pass; an empty chain is refused.
	_, _, err = ResolveInherited(context.Background(), cs, nil, "local", "1.0.0")
	assert.Error(t, err)
}

func TestResolveInherited_NameDecidesNotVersion(t *testing.T) {
	cs, m := inheritFixture(t)
	seedInheritWorkflow(t, cs, "client-1", "ver", v100)
	seedInheritWorkflow(t, cs, "msp", "ver", v100)
	seedInheritWorkflow(t, cs, "msp", "ver", SemanticVersion{Major: 2})
	chain := inheritChain(t, m, "client-1", "msp")
	ctx := context.Background()

	_, _, err := ResolveInherited(ctx, cs, chain, "ver", "2.0.0")
	assert.ErrorIs(t, err, ErrWorkflowNotFound)

	wf, owner, err := ResolveInherited(ctx, cs, chain, "ver", "1.0.0")
	require.NoError(t, err)
	assert.Equal(t, "client-1", owner)
	assert.Equal(t, v100, wf.SemanticVersion)
}

func TestResolveInherited_BadIdentifiersRefused(t *testing.T) {
	cs, _ := inheritFixture(t)
	ctx := context.Background()
	for _, chain := range [][]string{{"a/b"}, {"a..b"}, {`a\b`}, {""}} {
		_, _, err := ResolveInherited(ctx, cs, chain, "x", "1.0.0")
		assert.Error(t, err, "%v", chain)
	}
	_, _, err := ResolveInherited(ctx, cs, []string{"msp"}, "../x", "1.0.0")
	assert.Error(t, err)
	_, _, err = ResolveInherited(ctx, cs, []string{"msp"}, "x", "latest")
	assert.Error(t, err)
}

func TestResolveInherited_SubWorkflowReferencePinned(t *testing.T) {
	cs, m := inheritFixture(t)
	seedInheritWorkflow(t, cs, "msp", "child", v100)
	seedInheritWorkflow(t, cs, "root", "root-child", v100)
	seedInheritWorkflow(t, cs, "client-1", "parent", v100, Step{
		Name: "call", Type: StepTypeWorkflow, WorkflowCall: &WorkflowCallConfig{WorkflowName: "child"},
	})
	ctx := context.Background()
	chain := inheritChain(t, m, "client-1", "msp")

	parent, _, err := ResolveInherited(ctx, cs, chain, "parent", "1.0.0")
	require.NoError(t, err)
	ref := parent.Steps[0].WorkflowCall.WorkflowName
	child, owner, err := ResolveInherited(ctx, cs, chain, ref, "1.0.0")
	require.NoError(t, err)
	assert.Equal(t, "msp", owner)
	assert.Equal(t, "1.0.0", child.SemanticVersion.String())

	_, _, err = ResolveInherited(ctx, cs, chain, "root-child", "1.0.0")
	assert.ErrorIs(t, err, ErrWorkflowNotFound)
}

func TestResolveLatestInherited_SingleHolderLatestVersion(t *testing.T) {
	cs, m := inheritFixture(t)
	seedInheritWorkflow(t, cs, "msp", "shared", v100)
	seedInheritWorkflow(t, cs, "msp", "shared", SemanticVersion{Major: 1, Minor: 1})
	ctx := context.Background()
	chain := inheritChain(t, m, "client-1", "msp")

	wf, owner, err := ResolveLatestInherited(ctx, cs, chain, "shared", "")
	require.NoError(t, err)
	assert.Equal(t, "msp", owner)
	assert.Equal(t, "1.1.0", wf.SemanticVersion.String(), "the holder's latest version runs")

	wf, owner, err = ResolveLatestInherited(ctx, cs, chain, "shared", "msp")
	require.NoError(t, err)
	assert.Equal(t, "msp", owner)
	assert.Equal(t, "1.1.0", wf.SemanticVersion.String())
}

// Two holders on the chain and no origin is ambiguous, naming every holder nearest
// first, whatever their versions; an origin picks one.
func TestResolveLatestInherited_TwoHoldersAreAmbiguousUntilOriginIsNamed(t *testing.T) {
	cs, m := inheritFixture(t)
	seedInheritWorkflow(t, cs, "msp", "shared", SemanticVersion{Major: 2})
	seedInheritWorkflow(t, cs, "client-1", "shared", v100)
	ctx := context.Background()
	chain := inheritChain(t, m, "site-a", "msp")

	_, _, err := ResolveLatestInherited(ctx, cs, chain, "shared", "")
	require.ErrorIs(t, err, ErrWorkflowNameAmbiguous)
	var amb *AmbiguousWorkflowError
	require.ErrorAs(t, err, &amb)
	assert.Equal(t, []string{"client-1", "msp"}, amb.Holders)

	wf, owner, err := ResolveLatestInherited(ctx, cs, chain, "shared", "msp")
	require.NoError(t, err)
	assert.Equal(t, "msp", owner)
	assert.Equal(t, "2.0.0", wf.SemanticVersion.String())
	wf, owner, err = ResolveLatestInherited(ctx, cs, chain, "shared", "client-1")
	require.NoError(t, err)
	assert.Equal(t, "client-1", owner)
	assert.Equal(t, "1.0.0", wf.SemanticVersion.String())

	// An origin that is on the chain but holds nothing, or is off the chain, is not found.
	for _, origin := range []string{"site-a", "client-2", "root", "nobody"} {
		_, _, err = ResolveLatestInherited(ctx, cs, chain, "shared", origin)
		assert.ErrorIs(t, err, ErrWorkflowNotFound, origin)
	}
}

// A tenant holding only deprecated versions is a holder: it makes the name ambiguous
// and, named as origin, resolves as its own store does (its latest version).
func TestResolveLatestInherited_DeprecatedOnlyHolderCounts(t *testing.T) {
	cs, m := inheritFixture(t)
	seedInheritWorkflow(t, cs, "msp", "shared", v100)
	require.NoError(t, NewWorkflowStore(cs, "client-1").StoreWorkflow(context.Background(), &VersionedWorkflow{
		Workflow: Workflow{Name: "shared"}, SemanticVersion: SemanticVersion{Major: 3}, Deprecated: true,
	}))
	ctx := context.Background()
	chain := inheritChain(t, m, "client-1", "msp")

	_, _, err := ResolveLatestInherited(ctx, cs, chain, "shared", "")
	var amb *AmbiguousWorkflowError
	require.ErrorAs(t, err, &amb)
	assert.Equal(t, []string{"client-1", "msp"}, amb.Holders)

	wf, owner, err := ResolveLatestInherited(ctx, cs, chain, "shared", "client-1")
	require.NoError(t, err)
	assert.Equal(t, "client-1", owner)
	assert.True(t, wf.Deprecated)
	assert.Equal(t, "3.0.0", wf.SemanticVersion.String())
}

func TestResolveLatestInherited_NothingAboveTheCeilingOrBesideTheChain(t *testing.T) {
	cs, m := inheritFixture(t)
	seedInheritWorkflow(t, cs, "root", "root-only", v100)
	seedInheritWorkflow(t, cs, "client-2", "sibling-only", v100)
	seedInheritWorkflow(t, cs, "site-a", "child-only", v100)
	ctx := context.Background()
	chain := inheritChain(t, m, "client-1", "msp")

	for _, name := range []string{"root-only", "sibling-only", "child-only", "nobody-has-it"} {
		_, _, err := ResolveLatestInherited(ctx, cs, chain, name, "")
		assert.ErrorIs(t, err, ErrWorkflowNotFound, name)
	}
	_, _, err := ResolveLatestInherited(ctx, cs, chain, "root-only", "root")
	assert.ErrorIs(t, err, ErrWorkflowNotFound, "an origin above the ceiling is not on the chain")
}

func TestResolveLatestInherited_BadInputsRefused(t *testing.T) {
	cs, _ := inheritFixture(t)
	ctx := context.Background()
	for _, chain := range [][]string{nil, {"a/b"}, {"a..b"}, {`a\b`}, {""}} {
		_, _, err := ResolveLatestInherited(ctx, cs, chain, "x", "")
		assert.Error(t, err, "%v", chain)
	}
	_, _, err := ResolveLatestInherited(ctx, cs, []string{"msp"}, "../x", "")
	assert.Error(t, err)
	_, _, err = ResolveLatestInherited(ctx, nil, []string{"msp"}, "x", "")
	assert.Error(t, err)
}

func TestListInherited_EveryHolderWithOwner(t *testing.T) {
	cs, m := inheritFixture(t)
	seedInheritWorkflow(t, cs, "msp", "msp-only", v100)
	seedInheritWorkflow(t, cs, "msp", "clash", SemanticVersion{Major: 3})
	seedInheritWorkflow(t, cs, "client-1", "clash", v100)
	seedInheritWorkflow(t, cs, "client-1", "own", v100)
	seedInheritWorkflow(t, cs, "root", "root-only", v100)
	seedInheritWorkflow(t, cs, "client-2", "sibling-only", v100)

	got, err := ListInherited(context.Background(), cs, inheritChain(t, m, "client-1", "msp"))
	require.NoError(t, err)
	entries := map[string]string{}
	for _, e := range got {
		entries[e.OwnerTenant+"/"+e.Workflow.Name] = e.Workflow.SemanticVersion.String()
	}
	assert.Equal(t, map[string]string{
		"client-1/own": "1.0.0", "client-1/clash": "1.0.0", "msp/clash": "3.0.0", "msp/msp-only": "1.0.0",
	}, entries)

	_, err = ListInherited(context.Background(), cs, []string{"a/b"})
	assert.Error(t, err)
}
