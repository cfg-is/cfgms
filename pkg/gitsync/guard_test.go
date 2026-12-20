// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package gitsync_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/gitsync"
	cfgconfig "github.com/cfgis/cfgms/pkg/storage/interfaces/config"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
)

// ruleGuard is a DocumentGuard with fixed rules keyed on document content. It is a
// real implementation of the hook, for testing how the syncer uses it.
//
// PrepareStore: a document containing "refuse" is refused; any other is returned with
// "guarded: true" appended. PreparePrune: "keep" is replaced by "kept: true" (Source
// test-retained); "noprune" is refused; "takeover" is taken over by another writer
// (Source ui) during the first call; "flipflop" alternates replace and delete; any
// other is deleted.
type ruleGuard struct {
	namespace string // the only namespace it guards
	store     cfgconfig.ConfigStore

	mu         sync.Mutex
	pruneCalls map[string]int
}

func newRuleGuard(namespace string, store cfgconfig.ConfigStore) *ruleGuard {
	return &ruleGuard{namespace: namespace, store: store, pruneCalls: map[string]int{}}
}

func (g *ruleGuard) Guards(key *cfgconfig.ConfigKey) bool { return key.Namespace == g.namespace }

func (g *ruleGuard) PrepareStore(_ *cfgconfig.ConfigKey, _, next *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error) {
	data := string(next.Data)
	out := *next
	if strings.Contains(data, "refuse") {
		return nil, errors.New("refused by rule")
	}
	out.Data = []byte(data + "guarded: true\n")
	return &out, nil
}

func (g *ruleGuard) PreparePrune(key *cfgconfig.ConfigKey, current *cfgconfig.ConfigEntry) (*cfgconfig.ConfigEntry, error) {
	g.mu.Lock()
	g.pruneCalls[key.Name]++
	calls := g.pruneCalls[key.Name]
	g.mu.Unlock()

	data := string(current.Data)
	replacement := &cfgconfig.ConfigEntry{Data: []byte("kept: true\n"), Format: cfgconfig.ConfigFormatYAML, Source: "test-retained"}
	switch {
	case strings.Contains(data, "keep"):
		return replacement, nil
	case strings.Contains(data, "noprune"):
		return nil, errors.New("prune refused by rule")
	case strings.Contains(data, "takeover"):
		if calls == 1 {
			if err := g.store.StoreConfig(context.Background(), &cfgconfig.ConfigEntry{
				Key: key, Data: []byte("ui: true\n"), Format: cfgconfig.ConfigFormatYAML, Source: "ui",
			}); err != nil {
				return nil, err
			}
		}
		return replacement, nil
	case strings.Contains(data, "flipflop"):
		if calls%2 == 1 {
			return replacement, nil
		}
		return nil, nil
	}
	return nil, nil
}

func (g *ruleGuard) calls(name string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pruneCalls[name]
}

// plainOnlyStore exposes only the ConfigStore methods of a real store, so it has
// none of the capabilities cfgconfig.AtomicUpdate needs (no compare-and-swap, no
// private lock directory): the shape of a store that can only store and delete.
type plainOnlyStore struct{ cfgconfig.ConfigStore }

// errStoreFault is the failure faultyStore injects.
var errStoreFault = errors.New("injected store fault")

// faultyStore is a real store, with its private lock directory, whose StoreConfig fails
// for a document containing "storefail".
type faultyStore struct{ cfgconfig.ConfigStore }

func (s faultyStore) AtomicLockRoot() string {
	return s.ConfigStore.(cfgconfig.AtomicLockDirProvider).AtomicLockRoot()
}

func (s faultyStore) StoreConfig(ctx context.Context, e *cfgconfig.ConfigEntry) error {
	if strings.Contains(string(e.Data), "storefail") {
		return errStoreFault
	}
	return s.ConfigStore.StoreConfig(ctx, e)
}

func guardBinding(bareDir, namespace string) gitsync.ScopeBinding {
	return gitsync.ScopeBinding{TenantPath: "root/test-tenant", Namespace: namespace, OriginURL: bareDir, Branch: "main"}
}

func scopeStatus(t *testing.T, s *gitsync.Syncer, b gitsync.ScopeBinding) gitsync.ScopeStatus {
	t.Helper()
	for _, st := range s.Status() {
		if st.TenantPath == b.TenantPath && st.Namespace == b.Namespace {
			return st
		}
	}
	t.Fatalf("no status for %s/%s", b.TenantPath, b.Namespace)
	return gitsync.ScopeStatus{}
}

func entryData(t *testing.T, store cfgconfig.ConfigStore, ns, name string) string {
	t.Helper()
	e, err := store.GetConfig(context.Background(), &cfgconfig.ConfigKey{TenantID: "root/test-tenant", Namespace: ns, Name: name})
	require.NoError(t, err, "%s/%s", ns, name)
	return string(e.Data)
}

// Keys the guard does not guard are stored and pruned with plain StoreConfig and
// DeleteConfig, so a store without the atomic capabilities still syncs them; a key
// it guards needs them.
func TestDocumentGuard_UnguardedKeysUsePlainPath(t *testing.T) {
	bareDir, workDir, _ := newTestRepo(t, map[string]string{"a.yaml": "a: refuse\n", "b.yaml": "b: 1\n"})
	store := plainOnlyStore{pkgtesting.SetupTestStorage(t).GetConfigStore()}
	guard := newRuleGuard("guarded", store)
	syncer := newTestSyncerOnStore(t, store, gitsync.WithDocumentGuard(guard))
	ctx := context.Background()

	plain := guardBinding(bareDir, "plain")
	require.NoError(t, syncer.TriggerSync(ctx, plain))
	assert.Equal(t, "a: refuse\n", entryData(t, store, "plain", "a"), "the guard is not consulted for an unguarded key")
	assert.Equal(t, "b: 1\n", entryData(t, store, "plain", "b"))

	commitRemoval(t, workDir, map[string]string{"b.yaml": ""}, nil)
	require.NoError(t, syncer.TriggerSync(ctx, plain))
	assert.ErrorIs(t, getEntry(store, "plain", "b"), cfgconfig.ErrConfigNotFound)
	assert.Zero(t, guard.calls("b"))
	assert.Empty(t, scopeStatus(t, syncer, plain).LastError)

	err := syncer.TriggerSync(ctx, guardBinding(bareDir, "guarded"))
	assert.ErrorIs(t, err, cfgconfig.ErrNoAtomicLockDir, "a guarded key goes through the atomic update")
}

// guardedSyncer is a syncer whose guard guards the "guarded" namespace, over a real
// store with the atomic capabilities (and faultyStore's injected failure).
func guardedSyncer(t *testing.T) (*gitsync.Syncer, cfgconfig.ConfigStore, *ruleGuard) {
	t.Helper()
	store := faultyStore{pkgtesting.SetupTestStorage(t).GetConfigStore()}
	guard := newRuleGuard("guarded", store)
	return newTestSyncerOnStore(t, store, gitsync.WithDocumentGuard(guard)), store, guard
}

// A refused document is not stored: the stored entry stays (and is not pruned), it is
// listed in Refused and LastError, and the other files of the sync are stored as the
// guard returned them. A clean sync clears both.
func TestDocumentGuard_RefusalKeepsStoredEntry(t *testing.T) {
	bareDir, workDir, push := newTestRepo(t, map[string]string{"a.yaml": "a: 1\n", "b.yaml": "b: 1\n"})
	syncer, store, _ := guardedSyncer(t)
	b := guardBinding(bareDir, "guarded")
	ctx := context.Background()

	require.NoError(t, syncer.TriggerSync(ctx, b))
	assert.Equal(t, "a: 1\nguarded: true\n", entryData(t, store, "guarded", "a"), "the guard's entry is the one stored")

	push(map[string]string{"a.yaml": "a: refuse\n", "b.yaml": "b: 2\n"})
	require.NoError(t, syncer.TriggerSync(ctx, b), "a refusal is not a sync error")
	assert.Equal(t, "a: 1\nguarded: true\n", entryData(t, store, "guarded", "a"))
	assert.Equal(t, "b: 2\nguarded: true\n", entryData(t, store, "guarded", "b"))
	st := scopeStatus(t, syncer, b)
	assert.Equal(t, []gitsync.RefusedEntry{{Name: "a", Reason: "refused by rule"}}, st.Refused)
	assert.Equal(t, "gitsync: 1 config document(s) refused and kept at their stored content: a", st.LastError)
	assert.Equal(t, gitsync.SyncStateIdle, st.State)
	assert.Equal(t, runGit(t, workDir, "rev-parse", "HEAD"), st.LastSyncedSHA, "the commit counts as synced")

	push(map[string]string{"a.yaml": "a: 3\n"})
	require.NoError(t, syncer.TriggerSync(ctx, b))
	assert.Equal(t, "a: 3\nguarded: true\n", entryData(t, store, "guarded", "a"))
	st = scopeStatus(t, syncer, b)
	assert.Empty(t, st.Refused, "a clean sync clears the refusals")
	assert.Empty(t, st.LastError)
}

// A store failure inside the guarded path fails the sync: it is not a refusal, and the
// commit is not recorded as synced.
func TestDocumentGuard_StoreErrorIsSyncError(t *testing.T) {
	bareDir, _, push := newTestRepo(t, map[string]string{"a.yaml": "a: 1\n"})
	syncer, store, _ := guardedSyncer(t)
	b := guardBinding(bareDir, "guarded")
	ctx := context.Background()
	require.NoError(t, syncer.TriggerSync(ctx, b))
	syncedSHA := scopeStatus(t, syncer, b).LastSyncedSHA

	push(map[string]string{"a.yaml": "a: storefail\n"})
	err := syncer.TriggerSync(ctx, b)
	require.ErrorIs(t, err, errStoreFault)
	st := scopeStatus(t, syncer, b)
	assert.Equal(t, gitsync.SyncStateError, st.State)
	assert.Empty(t, st.Refused)
	assert.Equal(t, syncedSHA, st.LastSyncedSHA)
	assert.Equal(t, "a: 1\nguarded: true\n", entryData(t, store, "guarded", "a"))
}

// A prune asks the guard: a replacement is stored in place of the entry (and later
// syncs leave it, its Source not being git sync's), nil deletes it, and a refusal keeps
// the entry and is reported.
func TestDocumentGuard_PruneReplaceDeleteRefuse(t *testing.T) {
	bareDir, workDir, _ := newTestRepo(t, map[string]string{
		"k.yaml": "k: keep\n", "d.yaml": "d: 1\n", "n.yaml": "n: noprune\n", "x.yaml": "x: 1\n",
	})
	syncer, store, _ := guardedSyncer(t)
	b := guardBinding(bareDir, "guarded")
	ctx := context.Background()
	require.NoError(t, syncer.TriggerSync(ctx, b))

	commitRemoval(t, workDir, map[string]string{"k.yaml": "", "d.yaml": "", "n.yaml": ""}, nil)
	require.NoError(t, syncer.TriggerSync(ctx, b))

	kept, err := store.GetConfig(ctx, &cfgconfig.ConfigKey{TenantID: "root/test-tenant", Namespace: "guarded", Name: "k"})
	require.NoError(t, err)
	assert.Equal(t, "kept: true\n", string(kept.Data))
	assert.Equal(t, "test-retained", kept.Source)
	assert.ErrorIs(t, getEntry(store, "guarded", "d"), cfgconfig.ErrConfigNotFound)
	assert.Equal(t, "n: noprune\nguarded: true\n", entryData(t, store, "guarded", "n"))
	assert.Equal(t, []gitsync.RefusedEntry{{Name: "n", Reason: "prune refused by rule"}}, scopeStatus(t, syncer, b).Refused)
}

// An entry another writer takes over between the prune's steps (its Source is no longer
// git sync's) is left alone.
func TestDocumentGuard_PruneSkipsEntryTakenOver(t *testing.T) {
	bareDir, workDir, _ := newTestRepo(t, map[string]string{"t.yaml": "t: takeover\n", "x.yaml": "x: 1\n"})
	syncer, store, guard := guardedSyncer(t)
	b := guardBinding(bareDir, "guarded")
	ctx := context.Background()
	require.NoError(t, syncer.TriggerSync(ctx, b))

	commitRemoval(t, workDir, map[string]string{"t.yaml": ""}, nil)
	require.NoError(t, syncer.TriggerSync(ctx, b))

	e, err := store.GetConfig(ctx, &cfgconfig.ConfigKey{TenantID: "root/test-tenant", Namespace: "guarded", Name: "t"})
	require.NoError(t, err)
	assert.Equal(t, "ui", e.Source, "the other writer's entry is neither replaced nor deleted")
	assert.Equal(t, "ui: true\n", string(e.Data))
	assert.Equal(t, 1, guard.calls("t"), "the replacing step never asked the guard about an entry git sync no longer owns")
	assert.Empty(t, scopeStatus(t, syncer, b).Refused)
}

// A guard whose answer keeps flipping between replace and delete exhausts the prune's
// bounded retries: the sync fails with ErrAtomicRetryExhausted, the entry is kept and
// the commit is not recorded as synced.
func TestDocumentGuard_PruneRetryBound(t *testing.T) {
	bareDir, workDir, _ := newTestRepo(t, map[string]string{"f.yaml": "f: flipflop\n", "x.yaml": "x: 1\n"})
	syncer, store, guard := guardedSyncer(t)
	b := guardBinding(bareDir, "guarded")
	ctx := context.Background()
	require.NoError(t, syncer.TriggerSync(ctx, b))
	syncedSHA := scopeStatus(t, syncer, b).LastSyncedSHA

	commitRemoval(t, workDir, map[string]string{"f.yaml": ""}, nil)
	err := syncer.TriggerSync(ctx, b)
	require.ErrorIs(t, err, cfgconfig.ErrAtomicRetryExhausted)
	assert.Equal(t, 16, guard.calls("f"), "eight attempts, each asking once to delete and once to replace")
	assert.Equal(t, "f: flipflop\nguarded: true\n", entryData(t, store, "guarded", "f"))
	st := scopeStatus(t, syncer, b)
	assert.Equal(t, gitsync.SyncStateError, st.State)
	assert.Equal(t, syncedSHA, st.LastSyncedSHA)
}

// Refused reflects the most recent import attempt, also one that then fails, and
// LastError describes the newest outcome: a failure's error, with that attempt's
// refusals appended.
func TestDocumentGuard_StatusFollowsLatestAttempt(t *testing.T) {
	bareDir, _, push := newTestRepo(t, map[string]string{"a.yaml": "a: refuse\n"})
	syncer, _, _ := guardedSyncer(t)
	b := guardBinding(bareDir, "guarded")
	ctx := context.Background()
	refusedA := "gitsync: 1 config document(s) refused and kept at their stored content: a"

	require.NoError(t, syncer.TriggerSync(ctx, b))
	assert.Equal(t, refusedA, scopeStatus(t, syncer, b).LastError)

	// A failing attempt that refused nothing clears the earlier refusals.
	push(map[string]string{"a.yaml": "a: 1\n", "b.yaml": "b: storefail\n"})
	err := syncer.TriggerSync(ctx, b)
	require.ErrorIs(t, err, errStoreFault)
	st := scopeStatus(t, syncer, b)
	assert.Empty(t, st.Refused)
	assert.Equal(t, err.Error(), st.LastError)

	// A failing attempt that refused a document reports both.
	push(map[string]string{"a.yaml": "a: refuse again\n"})
	err = syncer.TriggerSync(ctx, b)
	require.ErrorIs(t, err, errStoreFault)
	st = scopeStatus(t, syncer, b)
	assert.Equal(t, []gitsync.RefusedEntry{{Name: "a", Reason: "refused by rule"}}, st.Refused)
	assert.Equal(t, err.Error()+"; "+refusedA, st.LastError)

	push(map[string]string{"a.yaml": "a: 2\n", "b.yaml": "b: 2\n"})
	require.NoError(t, syncer.TriggerSync(ctx, b))
	st = scopeStatus(t, syncer, b)
	assert.Empty(t, st.Refused)
	assert.Empty(t, st.LastError)
}
