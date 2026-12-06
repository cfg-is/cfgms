// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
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

// TestDNASyncFeedbackLoop_SuppressesSubsequentMismatch is the REQUIRED TEST for
// the Issue #2524 feedback loop: SyncDNA fires the post-sync hook, which sets
// the expected hash to the aggregate root of the synced fragments (as server.go's
// expectedDNAHash does). A heartbeat whose DNAAggregateRoot is the steward-style
// root of those fragments must then not count a mismatch; DNAHash is not compared.
func TestDNASyncFeedbackLoop_SuppressesSubsequentMismatch(t *testing.T) {
	ctx := context.Background()
	cp := &testFeedbackControlPlane{}

	// Real heartbeat service backed by the in-process control plane.
	heartbeatSvc, err := heartbeat.New(&heartbeat.Config{
		ControlPlane:     cp,
		HeartbeatTimeout: 15 * time.Second,
		CheckInterval:    5 * time.Second,
		Logger:           logging.NewNoopLogger(),
	})
	require.NoError(t, err)
	require.NoError(t, heartbeatSvc.Start(ctx))
	t.Cleanup(func() { _ = heartbeatSvc.Stop(context.Background()) })

	// Wire the mismatch callback so we can count triggers.
	var mu sync.Mutex
	var mismatchCount int
	heartbeatSvc.SetOnDNAHashMismatch(func(_ string) {
		mu.Lock()
		mismatchCount++
		mu.Unlock()
	})
	mismatches := func() int {
		mu.Lock()
		defer mu.Unlock()
		return mismatchCount
	}

	// Real controller service with storage.
	controllerSvc := NewControllerServiceWithStorage(logging.NewNoopLogger(), newTestFleetStorage(t))
	require.NoError(t, controllerSvc.RegisterSteward("dev-feedback", "tenant-fb", "", "active"))

	// Same definition as server.go's expectedDNAHash for DNA with fragments
	// (this package cannot import features/controller/server).
	controllerSvc.SetPostDNASyncHook(func(stewardID string, dna *commonpb.DNA) {
		root, rootErr := sdna.FragmentsAggregateRoot(dna.GetFragments())
		require.NoError(t, rootErr)
		heartbeatSvc.SetExpectedDNAHash(stewardID, root)
	})

	attrs := map[string]string{"os": "linux", "hostname": "fb-host", "version": "1.0"}
	dna := makeTestDNA("dev-feedback", attrs)
	require.NotEmpty(t, dna.GetFragments())

	// Steward-style root: AggregateRoot over (fragment_id, fragment_hash field).
	manifest := make([]*commonpb.ManifestEntry, 0, len(dna.GetFragments()))
	for _, f := range dna.GetFragments() {
		manifest = append(manifest, &commonpb.ManifestEntry{FragmentId: f.GetFragmentId(), FragmentHash: f.GetFragmentHash()})
	}
	stewardRoot, err := sdna.AggregateRoot(manifest)
	require.NoError(t, err)
	flatHash := stewarddna.ComputeHash(sdna.FlattenFragments(dna.GetFragments()))
	require.NotEqual(t, stewardRoot, flatHash)

	heartbeatWithRoot := func(root string) {
		t.Helper()
		require.NoError(t, cp.injectHeartbeat(ctx, &controlplaneTypes.Heartbeat{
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
