// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/features/controller/heartbeat"
	stewarddna "github.com/cfgis/cfgms/features/steward/dna"
	cpinterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	sdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
)

// testFeedbackControlPlane is a minimal in-process ControlPlaneProvider that lets
// tests drive heartbeat processing directly. It is NOT a mock — it captures the
// heartbeat handler registered by heartbeat.Service so tests can inject heartbeats
// and observe mismatch callback behaviour without a live gRPC stack.
type testFeedbackControlPlane struct {
	heartbeatHandler cpinterfaces.HeartbeatHandler
}

var _ cpinterfaces.ControlPlaneProvider = (*testFeedbackControlPlane)(nil)

func (p *testFeedbackControlPlane) Name() string      { return "test-feedback" }
func (p *testFeedbackControlPlane) IsConnected() bool { return true }
func (p *testFeedbackControlPlane) Initialize(_ context.Context, _ map[string]interface{}) error {
	return nil
}
func (p *testFeedbackControlPlane) Start(_ context.Context) error     { return nil }
func (p *testFeedbackControlPlane) Stop(_ context.Context) error      { return nil }
func (p *testFeedbackControlPlane) Reconnect(_ context.Context) error { return nil }
func (p *testFeedbackControlPlane) SendCommand(_ context.Context, _ *controlplaneTypes.SignedCommand) error {
	return nil
}
func (p *testFeedbackControlPlane) FanOutCommand(_ context.Context, _ *controlplaneTypes.SignedCommand, ids []string) (*controlplaneTypes.FanOutResult, error) {
	return &controlplaneTypes.FanOutResult{Succeeded: ids, Failed: map[string]error{}}, nil
}
func (p *testFeedbackControlPlane) SubscribeCommands(_ context.Context, _ string, _ cpinterfaces.CommandHandler) error {
	return nil
}
func (p *testFeedbackControlPlane) PublishEvent(_ context.Context, _ *controlplaneTypes.Event) error {
	return nil
}
func (p *testFeedbackControlPlane) SubscribeEvents(_ context.Context, _ *controlplaneTypes.EventFilter, _ cpinterfaces.EventHandler) error {
	return nil
}
func (p *testFeedbackControlPlane) SendHeartbeat(_ context.Context, _ *controlplaneTypes.Heartbeat) error {
	return nil
}
func (p *testFeedbackControlPlane) SubscribeHeartbeats(_ context.Context, handler cpinterfaces.HeartbeatHandler) error {
	p.heartbeatHandler = handler
	return nil
}
func (p *testFeedbackControlPlane) GetStats(_ context.Context) (*controlplaneTypes.ControlPlaneStats, error) {
	return &controlplaneTypes.ControlPlaneStats{}, nil
}

func (p *testFeedbackControlPlane) injectHeartbeat(ctx context.Context, hb *controlplaneTypes.Heartbeat) error {
	if p.heartbeatHandler == nil {
		return nil
	}
	return p.heartbeatHandler(ctx, hb)
}

// dnaFeedbackFixture is a controller service, with the steward dev-feedback registered, and
// a heartbeat service that are wired to each other as server.go wires them.
type dnaFeedbackFixture struct {
	cp         *testFeedbackControlPlane
	svc        *ControllerService
	heartbeats *heartbeat.Service
	mismatches func() int // the full syncs the heartbeats have requested
}

func newDNAFeedbackFixture(t *testing.T, dnaStorage *fleetStorage.Manager) *dnaFeedbackFixture {
	t.Helper()
	ctx := context.Background()
	f := &dnaFeedbackFixture{cp: &testFeedbackControlPlane{}}

	// Real heartbeat service backed by the in-process control plane.
	var err error
	f.heartbeats, err = heartbeat.New(&heartbeat.Config{
		ControlPlane:     f.cp,
		HeartbeatTimeout: 15 * time.Second,
		CheckInterval:    5 * time.Second,
		Logger:           logging.NewNoopLogger(),
	})
	require.NoError(t, err)
	require.NoError(t, f.heartbeats.Start(ctx))
	t.Cleanup(func() { _ = f.heartbeats.Stop(context.Background()) })

	var mismatchCount atomic.Int32
	f.heartbeats.SetOnDNAHashMismatch(func(string) { mismatchCount.Add(1) })
	f.mismatches = func() int { return int(mismatchCount.Load()) }

	f.svc = NewControllerServiceWithStorage(logging.NewNoopLogger(), dnaStorage)
	require.NoError(t, f.svc.RegisterSteward("dev-feedback", "tenant-fb", "", "active"))
	// Same definition as server.go's expectedDNAHash for DNA with fragments
	// (this package cannot import features/controller/server).
	f.svc.SetPostDNASyncHook(func(stewardID string, dna *commonpb.DNA) {
		root, rootErr := sdna.FragmentsAggregateRoot(dna.GetFragments())
		require.NoError(t, rootErr)
		f.heartbeats.SetExpectedDNAHash(stewardID, root)
	})
	f.svc.SetDNAStoreFailedHook(func(stewardID string, _ *commonpb.DNA) {
		f.heartbeats.ForgetExpectedDNAHash(stewardID)
	})
	return f
}

// stewardStyleRoot is the root a steward reports for dna: AggregateRoot over
// (fragment_id, fragment_hash field).
func stewardStyleRoot(t *testing.T, dna *commonpb.DNA) string {
	t.Helper()
	manifest := make([]*commonpb.ManifestEntry, 0, len(dna.GetFragments()))
	for _, f := range dna.GetFragments() {
		manifest = append(manifest, &commonpb.ManifestEntry{FragmentId: f.GetFragmentId(), FragmentHash: f.GetFragmentHash()})
	}
	root, err := sdna.AggregateRoot(manifest)
	require.NoError(t, err)
	return root
}

// TestDNASyncFeedbackLoop_SuppressesSubsequentMismatch is the REQUIRED TEST for
// the Issue #2524 feedback loop: SyncDNA fires the post-sync hook, which sets
// the expected hash to the aggregate root of the synced fragments (as server.go's
// expectedDNAHash does). A heartbeat whose DNAAggregateRoot is the steward-style
// root of those fragments must then not count a mismatch; DNAHash is not compared.
func TestDNASyncFeedbackLoop_SuppressesSubsequentMismatch(t *testing.T) {
	ctx := context.Background()
	f := newDNAFeedbackFixture(t, newTestFleetStorage(t))
	controllerSvc, heartbeatSvc, mismatches := f.svc, f.heartbeats, f.mismatches

	attrs := map[string]string{"os": "linux", "hostname": "fb-host", "version": "1.0"}
	dna := makeTestDNA("dev-feedback", attrs)
	require.NotEmpty(t, dna.GetFragments())

	stewardRoot := stewardStyleRoot(t, dna)
	flatHash := stewarddna.ComputeHash(sdna.FlattenFragments(dna.GetFragments()))
	require.NotEqual(t, stewardRoot, flatHash)

	heartbeatWithRoot := func(root string) {
		t.Helper()
		require.NoError(t, f.cp.injectHeartbeat(ctx, &controlplaneTypes.Heartbeat{
			StewardID:        "dev-feedback",
			Status:           controlplaneTypes.StatusHealthy,
			Timestamp:        time.Now(),
			DNAHash:          flatHash,
			DNAAggregateRoot: root,
		}))
	}

	// A stale, well-formed expected value: the synced root mismatches it.
	staleRoot := sdna.FragmentHash([]byte("old-stale-root"))
	require.NotEqual(t, stewardRoot, staleRoot)
	heartbeatSvc.SetExpectedDNAHash("dev-feedback", staleRoot)

	// Positive control: before the sync the steward's root counts a mismatch.
	heartbeatWithRoot(stewardRoot)
	require.Equal(t, 1, mismatches(), "a root differing from the stale expected value must count a mismatch")

	resp, err := controllerSvc.SyncDNA(ctx, dna)
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, resp.Code)
	require.Equal(t, "DNA synchronized", resp.Message)

	// After the sync the hook has moved the expected value to the synced root.
	heartbeatWithRoot(stewardRoot)
	assert.Equal(t, 1, mismatches(),
		"heartbeat carrying the synced root must NOT trigger a mismatch after SyncDNA updates the expected hash")
}

// A controller node without a registry entry for the steward reads the stored DNA, and this node's
// entry holds the DNA of the last sync. When the store write of a sync fails the two can differ, so a
// later heartbeat requests the full sync again, whether the device keeps its new DNA or returns to
// its earlier DNA.
func TestDNASyncFeedbackLoop_FailedStoreWriteIsRequestedAgain(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()
	dnaStorage := openFleetStorageAt(t, dataDir)
	t.Cleanup(func() { _ = dnaStorage.Close() })
	f := newDNAFeedbackFixture(t, dnaStorage)

	heartbeatOf := func(dna *commonpb.DNA) {
		t.Helper()
		require.NoError(t, f.cp.injectHeartbeat(ctx, &controlplaneTypes.Heartbeat{
			StewardID: "dev-feedback", Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
			DNAAggregateRoot: stewardStyleRoot(t, dna),
		}))
	}
	sync := func(dna *commonpb.DNA, want DNASyncOutcome) {
		t.Helper()
		resp, err := f.svc.SyncDNA(ctx, dna)
		require.NoError(t, err)
		require.Equal(t, want, resp.Outcome)
		require.Equal(t, commonpb.Status_OK, resp.Code)
		require.Equal(t, "DNA synchronized", resp.Message, "the answer to the steward does not depend on the store")
	}
	storedVersion := func() string {
		t.Helper()
		rec, err := dnaStorage.GetLatestByDeviceID(ctx, "dev-feedback")
		require.NoError(t, err)
		return FlattenDNAFragments(rec.DNA.GetFragments())["version"]
	}
	before := makeTestDNA("dev-feedback", map[string]string{"os": "linux", "hostname": "fb-host", "version": "1.0"})
	after := makeTestDNA("dev-feedback", map[string]string{"os": "linux", "hostname": "fb-host", "version": "2.0"})

	sync(before, DNAStored)
	heartbeatOf(before)
	require.Equal(t, 0, f.mismatches(), "precondition: the stored DNA is the expected one")

	// The connection of the store does not wait for a lock, so the write fails.
	syncNotStored := func(dna *commonpb.DNA) {
		t.Helper()
		release := (&slowWriteFixture{dataDir: dataDir}).holdWrites(t)
		defer release()
		sync(dna, DNAStoreFailed)
	}
	for i := 0; i < 3; i++ {
		syncNotStored(after)
		require.Equal(t, "1.0", storedVersion(), "precondition: the write failed")
		heartbeatOf(after)
		assert.Equal(t, 1, f.mismatches(), "the full sync is requested again, and not on every heartbeat")
	}
	sync(after, DNAStored)
	require.Equal(t, "2.0", storedVersion())
	heartbeatOf(after)
	assert.Equal(t, 1, f.mismatches(), "nothing is requested once the DNA is stored")

	syncNotStored(before)
	require.Equal(t, "2.0", storedVersion(), "precondition: the write failed")
	require.Equal(t, "1.0", FlattenDNAFragments(f.svc.registryDNA("dev-feedback").GetFragments())["version"])
	heartbeatOf(after)
	assert.Equal(t, 2, f.mismatches(), "a device that returned to its stored DNA is asked too")
	sync(after, DNAStored)
	assert.Equal(t, "2.0", FlattenDNAFragments(f.svc.registryDNA("dev-feedback").GetFragments())["version"],
		"that sync repairs the registry entry")
	heartbeatOf(after)
	assert.Equal(t, 2, f.mismatches())
}

// Two DNA syncs of one steward end together: the first is stored, and the write of the second
// fails. The registry entry then holds the DNA of the second and the store that of the first, so
// the root of the first must not be the expected one, also when its hook is the slower of the two.
func TestDNASyncFeedbackLoop_TheLastSyncDecidesTheExpectedRoot(t *testing.T) {
	ctx := context.Background()
	dnaStorage := openFleetStorageAt(t, t.TempDir())
	t.Cleanup(func() { _ = dnaStorage.Close() })
	f := newDNAFeedbackFixture(t, dnaStorage)
	first := makeTestDNA("dev-feedback", map[string]string{"os": "linux", "hostname": "fb-host", "version": "1.0"})
	second := makeTestDNA("dev-feedback", map[string]string{"os": "linux", "hostname": "fb-host", "version": "2.0"})

	type syncEnd struct {
		result *DNASyncResult
		err    error
	}
	secondEnd := make(chan syncEnd, 1)
	setExpected := f.svc.postDNASyncHook
	f.svc.SetPostDNASyncHook(func(stewardID string, dna *commonpb.DNA) {
		// The first sync is stored. When its DNA write lock is free, the second sync can
		// overtake this hook, and the test lets it: it goes on after the second has ended.
		lock := f.svc.dnaWriteLock(stewardID)
		overtakes := lock.TryLock()
		if overtakes {
			lock.Unlock()
		}
		assert.NoError(t, dnaStorage.Close(), "a write of a closed store fails")
		ended := make(chan struct{})
		go func() {
			defer close(ended)
			result, err := f.svc.SyncDNA(ctx, second)
			secondEnd <- syncEnd{result, err}
		}()
		if overtakes {
			<-ended
		}
		setExpected(stewardID, dna)
	})

	result, err := f.svc.SyncDNA(ctx, first)
	require.NoError(t, err)
	require.Equal(t, DNAStored, result.Outcome)
	last := <-secondEnd
	require.NoError(t, last.err)
	require.Equal(t, DNAStoreFailed, last.result.Outcome)

	require.NoError(t, f.cp.injectHeartbeat(ctx, &controlplaneTypes.Heartbeat{
		StewardID: "dev-feedback", Status: controlplaneTypes.StatusHealthy, Timestamp: time.Now(),
		DNAAggregateRoot: stewardStyleRoot(t, first),
	}))
	assert.Equal(t, 1, f.mismatches(), "the full sync is requested again")
}
