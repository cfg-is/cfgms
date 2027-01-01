// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package workflow

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
)

// Share records are new (namespace "workflow-shares"); no earlier shape of them exists,
// so there is no N-1 record to read.

func testShare(owner, name, version string) *WorkflowShare {
	return &WorkflowShare{OwnerTenant: owner, Name: name, Version: version, ContentHash: "hash-" + version,
		SharedBy: "admin-1", SharedAt: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
}

// A share record survives a new storage manager over the same files.
func TestWorkflowShareStore_DurableAcrossReopen(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	open := func() *interfaces.StorageManager {
		sm, err := interfaces.CreateOSSStorageManager(filepath.Join(dir, "flatfile"), filepath.Join(dir, "cfgms.db"))
		require.NoError(t, err)
		return sm
	}
	sm := open()
	require.NoError(t, NewWorkflowShareStore(sm.GetConfigStore(), nil).Put(context.Background(), testShare("msp", "patch", "1.0.0")))
	require.NoError(t, sm.Close())

	sm = open()
	t.Cleanup(func() { _ = sm.Close() })
	got, err := NewWorkflowShareStore(sm.GetConfigStore(), nil).Get(context.Background(), "msp", "patch")
	require.NoError(t, err)
	assert.Equal(t, testShare("msp", "patch", "1.0.0"), got)
}

// Put replaces the record (the pin moves), Delete removes it, and a missing record is
// ErrWorkflowShareNotFound.
func TestWorkflowShareStore_PutMovesPinAndDelete(t *testing.T) {
	cs, _ := inheritFixture(t)
	store := NewWorkflowShareStore(cs, nil)
	ctx := context.Background()

	_, err := store.Get(ctx, "msp", "patch")
	assert.ErrorIs(t, err, ErrWorkflowShareNotFound)
	require.NoError(t, store.Put(ctx, testShare("msp", "patch", "1.0.0")))
	require.NoError(t, store.Put(ctx, testShare("msp", "patch", "2.0.0")))
	got, err := store.Get(ctx, "msp", "patch")
	require.NoError(t, err)
	assert.Equal(t, "2.0.0", got.Version)

	require.NoError(t, store.Delete(ctx, "msp", "patch"))
	assert.ErrorIs(t, store.Delete(ctx, "msp", "patch"), ErrWorkflowShareNotFound)
	_, err = store.Get(ctx, "msp", "patch")
	assert.ErrorIs(t, err, ErrWorkflowShareNotFound)

	for _, bad := range []*WorkflowShare{
		{OwnerTenant: "msp", Name: "patch", Version: "x", ContentHash: "h", SharedBy: "a"},
		{OwnerTenant: "msp", Name: "../patch", Version: "1.0.0", ContentHash: "h", SharedBy: "a"},
		{OwnerTenant: "msp", Name: "patch", Version: "1.0.0", SharedBy: "a"},
		{OwnerTenant: "", Name: "patch", Version: "1.0.0", ContentHash: "h", SharedBy: "a"},
	} {
		assert.Error(t, store.Put(ctx, bad))
	}
}

// An undecodable record, or one whose body disagrees with its key, is skipped: the
// tenant's other shares are still listed, and the bad one shares nothing.
func TestWorkflowShareStore_CorruptRecordIsSkipped(t *testing.T) {
	cs, _ := inheritFixture(t)
	store := NewWorkflowShareStore(cs, nil)
	ctx := context.Background()
	require.NoError(t, store.Put(ctx, testShare("msp", "good", "1.0.0")))

	put := func(name string, data []byte) {
		require.NoError(t, cs.StoreConfig(ctx, &cfgconfig.ConfigEntry{
			Key:  &cfgconfig.ConfigKey{TenantID: "msp", Namespace: WorkflowShareNamespace, Name: name},
			Data: data, Format: cfgconfig.ConfigFormatJSON,
		}))
	}
	put("garbled", []byte(`{"owner_tenant":`))
	foreign, err := json.Marshal(testShare("client-1", "foreign", "1.0.0"))
	require.NoError(t, err)
	put("foreign", foreign)
	renamed, err := json.Marshal(testShare("msp", "other-name", "1.0.0"))
	require.NoError(t, err)
	put("renamed", renamed)

	shares, err := store.List(ctx, "msp")
	require.NoError(t, err)
	require.Len(t, shares, 1)
	assert.Equal(t, "good", shares[0].Name)
	for _, name := range []string{"garbled", "foreign", "renamed"} {
		_, err := store.Get(ctx, "msp", name)
		assert.ErrorIs(t, err, ErrWorkflowShareNotFound, name)
	}
}

// shareFixtureChain is client-1's chain in the inherit fixture: its own store, and msp
// and root holding names only through share records.
func shareFixtureChain() LookupChain {
	return LookupChain{Own: []string{"client-1"}, Shared: []string{"msp", "root"}}
}

// seedShare shares version v of name in owner. When owner stores that version, it is
// given a Publication over the shared content hash, as a published version has.
func seedShare(t *testing.T, cs cfgconfig.ConfigStore, owner, name string, v SemanticVersion) {
	t.Helper()
	share := testShare(owner, name, v.String())
	ws := NewWorkflowStore(cs, owner)
	if vw, err := ws.GetWorkflow(context.Background(), name, v); err == nil {
		vw.Publication = &Publication{ContentHash: share.ContentHash, SignerAccountID: "publisher"}
		require.NoError(t, ws.StoreWorkflow(context.Background(), vw))
	}
	require.NoError(t, NewWorkflowShareStore(cs, nil).Put(context.Background(), share))
}

// A pinned version is held only when it is exactly what was shared: an overwrite with no
// Publication, or with a Publication over other content, holds nothing, and a pinned
// version that cannot be loaded is skipped for that share only.
func TestSharedVersion_HeldOnlyWhenExactlyWhatWasShared(t *testing.T) {
	cs, _ := inheritFixture(t)
	ctx := context.Background()
	shares := NewWorkflowShareStore(cs, nil)
	seedInheritWorkflow(t, cs, "msp", "patch", v100)
	seedShare(t, cs, "msp", "patch", v100)
	seedInheritWorkflow(t, cs, "msp", "other", v100)
	seedShare(t, cs, "msp", "other", v100)
	chain := shareFixtureChain()
	_, err := ResolveLatestInChain(ctx, cs, shares, chain, "patch", "")
	require.NoError(t, err)

	seedInheritWorkflow(t, cs, "msp", "patch", v100, Step{Name: "overwritten"})
	_, err = ResolveLatestInChain(ctx, cs, shares, chain, "patch", "")
	assert.ErrorIs(t, err, ErrWorkflowNotFound, "an unpublished overwrite is not the shared version")

	vw, err := NewWorkflowStore(cs, "msp").GetWorkflow(ctx, "patch", v100)
	require.NoError(t, err)
	vw.Publication = &Publication{ContentHash: "another-hash"}
	require.NoError(t, NewWorkflowStore(cs, "msp").StoreWorkflow(ctx, vw))
	_, err = ResolveLatestInChain(ctx, cs, shares, chain, "patch", "")
	assert.ErrorIs(t, err, ErrWorkflowNotFound, "a republished overwrite is not the shared version")

	// A pinned version that cannot be decoded is skipped; the other share still lists.
	require.NoError(t, cs.StoreConfig(ctx, &cfgconfig.ConfigEntry{
		Key:  &cfgconfig.ConfigKey{TenantID: "msp", Namespace: WorkflowNamespace, Name: "patch", Scope: v100.String()},
		Data: []byte("{not yaml: ["), Format: cfgconfig.ConfigFormatYAML,
	}))
	got, err := ListInChain(ctx, cs, shares, chain)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "other", got[0].Workflow.Name)
	_, err = ResolveLatestInChain(ctx, cs, shares, chain, "patch", "")
	assert.ErrorIs(t, err, ErrWorkflowNotFound)
	_, err = ResolveLatestInChain(ctx, cs, shares, chain, "other", "")
	assert.NoError(t, err)
}

// A tenant of the Shared part holds a name only when it shares it, and holds exactly the
// pinned version: never its latest, never an unshared name.
func TestResolveLatestInChain_SharedTenantHoldsOnlyThePinnedVersion(t *testing.T) {
	cs, _ := inheritFixture(t)
	ctx := context.Background()
	shares := NewWorkflowShareStore(cs, nil)
	seedInheritWorkflow(t, cs, "msp", "patch", v100, Step{Name: "v1"})
	seedInheritWorkflow(t, cs, "msp", "patch", SemanticVersion{Major: 2}, Step{Name: "v2"})
	seedInheritWorkflow(t, cs, "msp", "unshared", v100)
	seedShare(t, cs, "msp", "patch", v100)

	found, err := ResolveLatestInChain(ctx, cs, shares, shareFixtureChain(), "patch", "")
	require.NoError(t, err)
	assert.Equal(t, "1.0.0", found.Workflow.SemanticVersion.String())
	assert.Equal(t, "msp", found.OwnerTenant)
	require.NotNil(t, found.Share)
	assert.Equal(t, "1.0.0", found.Share.Version)

	_, err = ResolveLatestInChain(ctx, cs, shares, shareFixtureChain(), "unshared", "")
	assert.ErrorIs(t, err, ErrWorkflowNotFound)
	_, err = ResolveLatestInChain(ctx, cs, shares, shareFixtureChain(), "unshared", "msp")
	assert.ErrorIs(t, err, ErrWorkflowNotFound, "origin naming an ancestor that does not share the name")
	_, err = ResolveLatestInChain(ctx, cs, shares, shareFixtureChain(), "patch", "client-2")
	assert.ErrorIs(t, err, ErrWorkflowNotFound, "origin off the chain")

	// A share whose pinned version is gone holds nothing.
	require.NoError(t, NewWorkflowStore(cs, "msp").DeleteWorkflow(ctx, "patch", v100))
	_, err = ResolveLatestInChain(ctx, cs, shares, shareFixtureChain(), "patch", "")
	assert.ErrorIs(t, err, ErrWorkflowNotFound)

	_, err = ResolveLatestInChain(ctx, cs, nil, shareFixtureChain(), "patch", "")
	assert.Error(t, err, "a Shared part needs a share store")
}

// Every holder counts: an own holder and a sharing ancestor, or two sharing ancestors,
// are ambiguous without origin, nearest first; origin picks one.
func TestResolveLatestInChain_HoldersAcrossBothParts(t *testing.T) {
	cs, _ := inheritFixture(t)
	ctx := context.Background()
	shares := NewWorkflowShareStore(cs, nil)
	for _, owner := range []string{"client-1", "msp", "root"} {
		seedInheritWorkflow(t, cs, owner, "dup", v100, Step{Name: owner})
	}
	seedShare(t, cs, "msp", "dup", v100)
	seedShare(t, cs, "root", "dup", v100)

	_, err := ResolveLatestInChain(ctx, cs, shares, shareFixtureChain(), "dup", "")
	var ambiguous *AmbiguousWorkflowError
	require.ErrorAs(t, err, &ambiguous)
	assert.Equal(t, []string{"client-1", "msp", "root"}, ambiguous.Holders)
	for _, origin := range []string{"client-1", "msp", "root"} {
		found, err := ResolveLatestInChain(ctx, cs, shares, shareFixtureChain(), "dup", origin)
		require.NoError(t, err)
		assert.Equal(t, origin, found.OwnerTenant)
		assert.Equal(t, origin != "client-1", found.Share != nil)
	}
}

// ListInChain lists the own tenants' workflows and each sharing tenant's pinned versions,
// never an unshared workflow of a sharing tenant.
func TestListInChain_SharedEntriesOnly(t *testing.T) {
	cs, _ := inheritFixture(t)
	ctx := context.Background()
	shares := NewWorkflowShareStore(cs, nil)
	seedInheritWorkflow(t, cs, "client-1", "own", v100)
	seedInheritWorkflow(t, cs, "msp", "patch", v100)
	seedInheritWorkflow(t, cs, "msp", "patch", SemanticVersion{Major: 2})
	seedInheritWorkflow(t, cs, "msp", "unshared", v100)
	seedInheritWorkflow(t, cs, "root", "base", v100)
	seedShare(t, cs, "msp", "patch", v100)
	seedShare(t, cs, "root", "base", v100)
	seedShare(t, cs, "root", "gone", v100)

	got, err := ListInChain(ctx, cs, shares, shareFixtureChain())
	require.NoError(t, err)
	byKey := map[string]InheritedWorkflow{}
	for _, h := range got {
		byKey[h.OwnerTenant+"/"+h.Workflow.Name] = h
	}
	require.Len(t, byKey, 3)
	assert.Nil(t, byKey["client-1/own"].Share)
	assert.Equal(t, "1.0.0", byKey["msp/patch"].Workflow.SemanticVersion.String(), "the pinned version, not the latest")
	require.NotNil(t, byKey["msp/patch"].Share)
	require.NotNil(t, byKey["root/base"].Share)
}
