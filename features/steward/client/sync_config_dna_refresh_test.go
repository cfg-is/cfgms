// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Tests that a sync_config apply refreshes the steward's DNA fragments and
// aggregate root before it publishes the config-hash DNA update (Issue #6795).
//
// Before the fix, syncConfigNow re-collected only the attribute map after a
// successful apply, so the EventDNAChanged payload (Details["dna"]) and the
// aggregate root reported by the next heartbeat still described the fragment
// set from the last RefreshCurrentDNA / refresh tick rather than the state the
// apply had just produced.
package client

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/steward/execution"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
)

// ---------------------------------------------------------------------------
// Test-local collectors and control plane
// ---------------------------------------------------------------------------

// trackedFragmentCollector wraps mutableFragmentAttrCollector with
// CollectFragmentsTracked so RefreshCurrentDNA treats it as a FragmentCollector
// and stores its fragments — the same plain wrapper the production
// dnaCollectorAdapter provides. It can also be told to fail CollectAttributes,
// which RefreshCurrentDNA and syncConfigNow handle differently.
type trackedFragmentCollector struct {
	*mutableFragmentAttrCollector
	errMu   sync.Mutex
	attrErr error
}

var (
	_ DNACollector      = (*trackedFragmentCollector)(nil)
	_ FragmentCollector = (*trackedFragmentCollector)(nil)
)

func (c *trackedFragmentCollector) CollectAttributes(ctx context.Context) (map[string]string, error) {
	c.errMu.Lock()
	err := c.attrErr
	c.errMu.Unlock()
	if err != nil {
		return nil, err
	}
	return c.mutableFragmentAttrCollector.CollectAttributes(ctx)
}

func (c *trackedFragmentCollector) CollectFragmentsTracked(ctx context.Context) ([]*commonpb.Fragment, error) {
	return c.CollectFragments(ctx), nil
}

// setAttributes replaces what the next CollectAttributes returns: attrs when
// err is nil, otherwise err.
func (c *trackedFragmentCollector) setAttributes(attrs map[string]string, err error) {
	c.mu.Lock()
	c.attrs = attrs
	c.mu.Unlock()
	c.errMu.Lock()
	c.attrErr = err
	c.errMu.Unlock()
}

// moduleCompositeCollector composes one fixed host fragment with the client's
// module fragments, the same composition dnaCollectorAdapter.CollectFragments
// uses in cmd/steward/main.go, so a real file apply shows up in its output.
type moduleCompositeCollector struct {
	client *TransportClient
	host   *commonpb.Fragment
	attrs  map[string]string
}

var (
	_ DNACollector      = (*moduleCompositeCollector)(nil)
	_ FragmentCollector = (*moduleCompositeCollector)(nil)
)

func (m *moduleCompositeCollector) CollectAttributes(_ context.Context) (map[string]string, error) {
	return copyStringMap(m.attrs), nil
}

func (m *moduleCompositeCollector) CollectFragments(ctx context.Context) []*commonpb.Fragment {
	return append([]*commonpb.Fragment{m.host}, m.client.CollectModuleFragments(ctx)...)
}

func (m *moduleCompositeCollector) CollectFragmentsTracked(ctx context.Context) ([]*commonpb.Fragment, error) {
	return m.CollectFragments(ctx), nil
}

// ---------------------------------------------------------------------------
// Setup helpers
// ---------------------------------------------------------------------------

// newDNAApplyClient returns a client whose data plane serves a signed config
// carrying resources, backed by a real executor built with the default
// (built-in modules) factory and a control plane that records events and
// heartbeats (heartbeatCapture, panic_guard_test.go).
func newDNAApplyClient(t *testing.T, stewardID string, resources []*controllerpb.ResourceConfig) (*TransportClient, *heartbeatCapture, *execution.Executor) {
	t.Helper()
	_, signer, certPEM := newSigningCA(t)
	configData := marshalSignedConfig(t, signer, &controllerpb.StewardConfig{
		Steward:   &controllerpb.StewardSettings{Id: stewardID},
		Resources: resources,
	})
	sess := &configReturnSession{
		testDataPlaneSession: *newTestSession(),
		transfer:             buildSignedConfigTransfer(t, signer, configData, "v-"+stewardID),
	}

	exec, err := execution.NewExecutor(&execution.ExecutorConfig{Logger: newTestLogger(t)})
	require.NoError(t, err)
	t.Cleanup(exec.StopMonitors)

	cp := &heartbeatCapture{eventCapture: newEventCapture()}
	c := newMinimalClientWithCP(t, sess, exec, cp, stewardID, "tenant-"+stewardID)
	c.signingCertPEMs = []string{certPEM}
	return c, cp, exec
}

// fragmentSetsAB returns fragment set A and set B: B keeps A's ids, changes
// the hash of one of them, and adds one more fragment.
func fragmentSetsAB(t *testing.T) (a, b []*commonpb.Fragment) {
	t.Helper()
	a, _ = makeClientFragments(t, 2)
	b = []*commonpb.Fragment{
		a[0],
		mustTestFragment(t, a[1].GetFragmentId(), map[string]interface{}{"v": "changed"}),
		mustTestFragment(t, "frag-added", map[string]interface{}{"v": "added"}),
	}
	require.NotEqual(t, a[1].GetFragmentHash(), b[1].GetFragmentHash())
	return a, b
}

// fragmentApplyFixture is a resourceless-config client whose collector holds
// fragment set A and has been refreshed, so A is the stored pre-apply state.
type fragmentApplyFixture struct {
	c         *TransportClient
	cp        *heartbeatCapture
	collector *trackedFragmentCollector
	a, b      []*commonpb.Fragment
}

func newFragmentApplyFixture(t *testing.T, stewardID string) *fragmentApplyFixture {
	t.Helper()
	c, cp, _ := newDNAApplyClient(t, stewardID, nil)
	a, b := fragmentSetsAB(t)
	collector := &trackedFragmentCollector{
		mutableFragmentAttrCollector: &mutableFragmentAttrCollector{
			attrs:     map[string]string{"hostname": "host-a", "os": "linux"},
			fragments: a,
		},
	}
	c.mu.Lock()
	c.dnaCollector = collector
	c.mu.Unlock()
	return &fragmentApplyFixture{c: c, cp: cp, collector: collector, a: a, b: b}
}

// refresh runs RefreshCurrentDNA and asserts the stored root now covers A.
func (f *fragmentApplyFixture) refresh(t *testing.T) {
	t.Helper()
	require.NoError(t, f.c.RefreshCurrentDNA(context.Background()))
	rootA := aggregateRootOf(t, manifestOf(f.a))
	require.NotEmpty(t, rootA)
	require.Equal(t, rootA, currentAggregateRoot(f.c),
		"pre-apply root must be A's root: RefreshCurrentDNA must have stored A")
}

// applyB switches the collector to set B and runs syncConfigNow, returning
// the manifest carried by the published EventDNAChanged.
func (f *fragmentApplyFixture) applyB(t *testing.T) []*commonpb.ManifestEntry {
	t.Helper()
	f.collector.setFragments(f.b)
	require.NoError(t, f.c.syncConfigNow(context.Background(), "cmd-dna-refresh", nil))
	return publishedDNAManifest(t, drainEvents(f.cp.events))
}

func aggregateRootOf(t *testing.T, manifest []*commonpb.ManifestEntry) string {
	t.Helper()
	root, err := pkgdna.AggregateRoot(manifest)
	require.NoError(t, err)
	return root
}

func currentAggregateRoot(c *TransportClient) string {
	c.dnaMu.RLock()
	defer c.dnaMu.RUnlock()
	return c.currentDNAAggregateRoot
}

// manifestIndex maps fragment id to fragment hash.
func manifestIndex(manifest []*commonpb.ManifestEntry) map[string]string {
	out := make(map[string]string, len(manifest))
	for _, e := range manifest {
		out[e.GetFragmentId()] = e.GetFragmentHash()
	}
	return out
}

// publishedDNAManifest finds the EventDNAChanged among events and decodes its
// Details["dna"] protojson array (marshalFragmentsToJSONString) into the
// (fragment_id, fragment_hash) manifest, in payload order.
func publishedDNAManifest(t *testing.T, events []*cpTypes.Event) []*commonpb.ManifestEntry {
	t.Helper()
	var dnaEvent *cpTypes.Event
	for _, evt := range events {
		if evt.Type == cpTypes.EventDNAChanged {
			dnaEvent = evt
			break
		}
	}
	require.NotNil(t, dnaEvent, "syncConfigNow must publish an EventDNAChanged")

	payload, ok := dnaEvent.Details["dna"].(string)
	require.True(t, ok, "EventDNAChanged must carry the fragment payload as a JSON string")
	var rawElems []json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(payload), &rawElems), "fragment payload must be a JSON array")

	frags := make([]*commonpb.Fragment, 0, len(rawElems))
	for _, raw := range rawElems {
		var f commonpb.Fragment
		require.NoError(t, protojson.Unmarshal(raw, &f))
		frags = append(frags, &f)
	}
	return manifestOf(frags)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// TestSyncConfigNow_RefreshesFragmentsAndRootBeforePublish proves the apply
// publishes the post-apply fragment set, stores its root, and that the next
// heartbeat reports that root.
func TestSyncConfigNow_RefreshesFragmentsAndRootBeforePublish(t *testing.T) {
	f := newFragmentApplyFixture(t, "steward-dna-refresh")
	f.refresh(t)

	published := f.applyB(t)

	assert.Equal(t, manifestIndex(manifestOf(f.b)), manifestIndex(published),
		"the published fragment ids and hashes must be exactly set B")
	rootB := aggregateRootOf(t, manifestOf(f.b))
	assert.Equal(t, rootB, currentAggregateRoot(f.c), "stored aggregate root must cover set B")

	require.NoError(t, f.c.SendHeartbeat(context.Background(), "healthy", nil))
	beats := f.cp.snapshot()
	require.Len(t, beats, 1, "SendHeartbeat must reach the control plane")
	assert.Equal(t, rootB, beats[0].DNAAggregateRoot, "heartbeat after the apply must report set B's root")
}

// TestSyncConfigNow_FileApply_PublishesPostSetModuleFragment drives a real file
// apply through syncConfigNow and checks that the module fragment for the file
// reaches the event and the stored root.
func TestSyncConfigNow_FileApply_PublishesPostSetModuleFragment(t *testing.T) {
	dir := t.TempDir()
	// The executor keys an untyped module's resource on its "path" value, so
	// the fragment id is exactly this (slash-separated) string.
	path := filepath.ToSlash(filepath.Join(dir, "managed.txt"))
	require.NoError(t, os.WriteFile(path, []byte("old"), 0o600))

	fileConfig, err := structpb.NewStruct(map[string]interface{}{
		"path":              path,
		"content":           "new",
		"allowed_base_path": filepath.ToSlash(dir),
	})
	require.NoError(t, err)

	c, cp, _ := newDNAApplyClient(t, "steward-dna-file", []*controllerpb.ResourceConfig{
		{Name: "managed-file", Module: "file", Config: fileConfig},
	})
	collector := &moduleCompositeCollector{
		client: c,
		host:   mustTestFragment(t, "host:os", map[string]interface{}{"os": "test-os"}),
		attrs:  map[string]string{"hostname": "host-file", "os": "test-os"},
	}
	c.mu.Lock()
	c.dnaCollector = collector
	c.mu.Unlock()

	require.NoError(t, c.RefreshCurrentDNA(context.Background()))
	r0 := currentAggregateRoot(c)
	require.NotEmpty(t, r0, "RefreshCurrentDNA must store a pre-apply root")
	c.dnaMu.RLock()
	preHashes := manifestIndex(manifestOf(c.currentDNAFragments))
	c.dnaMu.RUnlock()

	require.NoError(t, c.syncConfigNow(context.Background(), "cmd-dna-file", nil))

	onDisk, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "new", string(onDisk), "the apply must have written the file")

	published := publishedDNAManifest(t, drainEvents(cp.events))
	postHash, found := manifestIndex(published)[path]
	require.True(t, found, "published fragments must include the file resource %q; got %v", path, manifestIndex(published))
	if preHash, wasPresent := preHashes[path]; wasPresent {
		assert.NotEqual(t, preHash, postHash, "the file fragment must carry the post-Set state")
	}

	root := currentAggregateRoot(c)
	assert.NotEqual(t, r0, root, "stored root must change after the file apply")
	assert.Equal(t, aggregateRootOf(t, published), root, "stored root must cover the published fragment set")
}

// TestSyncConfigNow_FragmentRefreshDoesNotDependOnAttributes proves the
// fragment store and publish happen whether the post-apply attribute collect
// returns attributes, nothing, or an error.
func TestSyncConfigNow_FragmentRefreshDoesNotDependOnAttributes(t *testing.T) {
	cases := []struct {
		name  string
		attrs map[string]string
		err   error
	}{
		{name: "non-empty attributes", attrs: map[string]string{"hostname": "host-b", "os": "linux"}},
		{name: "empty attributes", attrs: map[string]string{}},
		{name: "attribute collect error", err: errors.New("attribute collect failed")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFragmentApplyFixture(t, "steward-dna-attrs")
			f.refresh(t)
			f.collector.setAttributes(tc.attrs, tc.err)

			published := f.applyB(t)

			assert.Equal(t, manifestIndex(manifestOf(f.b)), manifestIndex(published),
				"set B must be published regardless of the attribute collect outcome")
			assert.Equal(t, aggregateRootOf(t, manifestOf(f.b)), currentAggregateRoot(f.c),
				"set B must be stored regardless of the attribute collect outcome")
		})
	}
}

// TestSyncConfigNow_KeepsBulkFragments proves the post-apply store keeps the
// bulk lane built by the observe sweep: the collector only produces host
// fragments, so wiping the bulk lane would lose per-object state.
func TestSyncConfigNow_KeepsBulkFragments(t *testing.T) {
	f := newFragmentApplyFixture(t, "steward-dna-bulk")
	f.c.bulkKinds = map[string]bool{"user": true}
	f.c.setCurrentDNAFragments(append(append([]*commonpb.Fragment{}, f.a...), bulkFragments("user", 3)...))
	f.refresh(t)

	f.c.dnaMu.RLock()
	bulkBefore := manifestIndex(manifestOf(f.c.currentBulkFragments))
	bulkRootBefore := f.c.currentBulkRoot
	f.c.dnaMu.RUnlock()
	require.Len(t, bulkBefore, 3)
	require.NotEmpty(t, bulkRootBefore)

	f.applyB(t)

	f.c.dnaMu.RLock()
	bulkAfter := manifestIndex(manifestOf(f.c.currentBulkFragments))
	bulkRootAfter := f.c.currentBulkRoot
	f.c.dnaMu.RUnlock()
	assert.Equal(t, bulkBefore, bulkAfter, "bulk fragments must survive the post-apply fragment store")
	assert.Equal(t, bulkRootBefore, bulkRootAfter, "bulk root must survive the post-apply fragment store")
	assert.Equal(t, aggregateRootOf(t, manifestOf(f.b)), currentAggregateRoot(f.c),
		"host root must still move to set B")
}
