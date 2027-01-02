// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package server

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	"github.com/cfgis/cfgms/features/controller/commands"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/features/controller/heartbeat"
	"github.com/cfgis/cfgms/features/controller/service"
	stewarddna "github.com/cfgis/cfgms/features/steward/dna"
	cpinterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	sdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
)

// testDNAWiringControlPlane is a minimal in-process ControlPlaneProvider that records
// SendCommand calls and delivers injected heartbeats to a registered handler. It is
// NOT a mock — it implements the real interface and records side-effects so server
// wiring tests can observe them without requiring a live gRPC stack.
type testDNAWiringControlPlane struct {
	mu               sync.Mutex
	sentCommands     []*controlplaneTypes.SignedCommand
	heartbeatHandler cpinterfaces.HeartbeatHandler
}

var _ cpinterfaces.ControlPlaneProvider = (*testDNAWiringControlPlane)(nil)

func (p *testDNAWiringControlPlane) Name() string      { return "test-dna-wiring" }
func (p *testDNAWiringControlPlane) IsConnected() bool { return true }
func (p *testDNAWiringControlPlane) Initialize(_ context.Context, _ map[string]interface{}) error {
	return nil
}
func (p *testDNAWiringControlPlane) Start(_ context.Context) error     { return nil }
func (p *testDNAWiringControlPlane) Stop(_ context.Context) error      { return nil }
func (p *testDNAWiringControlPlane) Reconnect(_ context.Context) error { return nil }
func (p *testDNAWiringControlPlane) SendCommand(_ context.Context, sc *controlplaneTypes.SignedCommand) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sentCommands = append(p.sentCommands, sc)
	return nil
}
func (p *testDNAWiringControlPlane) FanOutCommand(_ context.Context, _ *controlplaneTypes.SignedCommand, ids []string) (*controlplaneTypes.FanOutResult, error) {
	return &controlplaneTypes.FanOutResult{Succeeded: ids, Failed: map[string]error{}}, nil
}
func (p *testDNAWiringControlPlane) SubscribeCommands(_ context.Context, _ string, _ cpinterfaces.CommandHandler) error {
	return nil
}
func (p *testDNAWiringControlPlane) PublishEvent(_ context.Context, _ *controlplaneTypes.Event) error {
	return nil
}
func (p *testDNAWiringControlPlane) SubscribeEvents(_ context.Context, _ *controlplaneTypes.EventFilter, _ cpinterfaces.EventHandler) error {
	return nil
}
func (p *testDNAWiringControlPlane) SendHeartbeat(_ context.Context, _ *controlplaneTypes.Heartbeat) error {
	return nil
}
func (p *testDNAWiringControlPlane) SubscribeHeartbeats(_ context.Context, handler cpinterfaces.HeartbeatHandler) error {
	p.heartbeatHandler = handler
	return nil
}
func (p *testDNAWiringControlPlane) GetStats(_ context.Context) (*controlplaneTypes.ControlPlaneStats, error) {
	return &controlplaneTypes.ControlPlaneStats{}, nil
}

// injectHeartbeat drives the registered heartbeat handler directly, simulating a
// steward heartbeat arriving on the control plane.
func (p *testDNAWiringControlPlane) injectHeartbeat(ctx context.Context, hb *controlplaneTypes.Heartbeat) error {
	if p.heartbeatHandler == nil {
		return nil
	}
	return p.heartbeatHandler(ctx, hb)
}

// syncDNAStewardIDs returns the steward IDs from all sync_dna commands recorded so far.
func (p *testDNAWiringControlPlane) syncDNAStewardIDs() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var ids []string
	for _, sc := range p.sentCommands {
		if sc.Command.Type == controlplaneTypes.CommandSyncDNA {
			ids = append(ids, sc.Command.StewardID)
		}
	}
	return ids
}

// newDurableFleetStorage returns a durable fleet storage manager in t.TempDir().
func newDurableFleetStorage(t *testing.T, logger logging.Logger) *fleetStorage.Manager {
	t.Helper()
	fleetCfg := fleetStorage.DefaultConfig()
	fleetCfg.DataDir = t.TempDir()
	fleetCfg.EnableDeduplication = false
	mgr, err := fleetStorage.NewManager(fleetCfg, logger)
	require.NoError(t, err)
	t.Cleanup(func() { _ = mgr.Close() })
	return mgr
}

// newDurableControllerService returns a ControllerService backed by its own
// durable fleet storage manager.
func newDurableControllerService(t *testing.T, logger logging.Logger) *service.ControllerService {
	t.Helper()
	return service.NewControllerServiceWithStorage(logger, newDurableFleetStorage(t, logger))
}

// newDNAWiringServices returns a started heartbeat service and a command
// publisher, both on cp.
func newDNAWiringServices(t *testing.T, cp *testDNAWiringControlPlane) (*heartbeat.Service, *commands.Publisher) {
	t.Helper()
	pub, err := commands.New(&commands.Config{
		ControlPlane: cp,
		Logger:       logging.NewNoopLogger(),
	})
	require.NoError(t, err)

	heartbeatSvc, err := heartbeat.New(&heartbeat.Config{
		ControlPlane:     cp,
		HeartbeatTimeout: 15 * time.Second,
		CheckInterval:    5 * time.Second,
		Logger:           logging.NewNoopLogger(),
	})
	require.NoError(t, err)
	require.NoError(t, heartbeatSvc.Start(context.Background()))
	t.Cleanup(func() { _ = heartbeatSvc.Stop(context.Background()) })
	return heartbeatSvc, pub
}

// stewardRoot is the aggregate root a steward puts in Heartbeat.DNAAggregateRoot:
// AggregateRoot over (fragment_id, fragment_hash field) of its host fragments.
func stewardRoot(t *testing.T, frags []*commonpb.Fragment) string {
	t.Helper()
	manifest := make([]*commonpb.ManifestEntry, 0, len(frags))
	for _, f := range frags {
		manifest = append(manifest, &commonpb.ManifestEntry{
			FragmentId:   f.GetFragmentId(),
			FragmentHash: f.GetFragmentHash(),
		})
	}
	root, err := sdna.AggregateRoot(manifest)
	require.NoError(t, err)
	require.True(t, sdna.IsValidAggregateRoot(root))
	return root
}

// decodedDNA returns DNA in the shape the transport decoder hands to SyncDNA:
// Id, Fragments and AttributeCount only.
func decodedDNA(stewardID string, frags []*commonpb.Fragment) *commonpb.DNA {
	return &commonpb.DNA{
		Id:             stewardID,
		Fragments:      frags,
		AttributeCount: int32(len(sdna.FlattenFragments(frags))),
	}
}

// requireFullSync runs SyncDNA and requires the success path (not the
// integrity-rejection path).
func requireFullSync(t *testing.T, svc *service.ControllerService, dna *commonpb.DNA) {
	t.Helper()
	status, err := svc.SyncDNA(context.Background(), dna)
	require.NoError(t, err)
	require.Equal(t, commonpb.Status_OK, status.Code)
	require.Equal(t, "DNA synchronized", status.Message)
}

// sendStewardHeartbeat injects a heartbeat carrying the steward-computed root
// of frags and the flat-attribute hash of the same facts.
func sendStewardHeartbeat(t *testing.T, cp *testDNAWiringControlPlane, stewardID string, frags []*commonpb.Fragment) {
	t.Helper()
	require.NoError(t, cp.injectHeartbeat(context.Background(), &controlplaneTypes.Heartbeat{
		StewardID:        stewardID,
		Status:           controlplaneTypes.StatusHealthy,
		Timestamp:        time.Now(),
		DNAHash:          stewarddna.ComputeHash(sdna.FlattenFragments(frags)),
		DNAAggregateRoot: stewardRoot(t, frags),
	}))
}

// postSyncFixture is a controller wired as server.go wires it: the real
// mismatch trigger and post-DNA-sync hook on a durable ControllerService.
type postSyncFixture struct {
	cp        *testDNAWiringControlPlane
	svc       *service.ControllerService
	storage   *fleetStorage.Manager
	stewardID string
	frags     []*commonpb.Fragment
}

// newPostSyncFixture wires the fixture, registers one steward and completes
// one full sync of its fragments.
func newPostSyncFixture(t *testing.T) *postSyncFixture {
	t.Helper()
	logger := logging.NewNoopLogger()
	cp := &testDNAWiringControlPlane{}
	heartbeatSvc, pub := newDNAWiringServices(t, cp)
	storage := newDurableFleetStorage(t, logger)
	svc := service.NewControllerServiceWithStorage(logger, storage)

	wireDNAHashMismatchTrigger(logger, heartbeatSvc, pub)
	wirePostDNASyncExpectedHash(logger, svc, heartbeatSvc)

	const stewardID = "steward-post-sync"
	require.NoError(t, svc.RegisterSteward(stewardID, "tenant-1", "", "active"))

	frags := validDNA(stewardID, 1).GetFragments()
	requireFullSync(t, svc, decodedDNA(stewardID, frags))
	return &postSyncFixture{cp: cp, svc: svc, storage: storage, stewardID: stewardID, frags: frags}
}

// TestServerWiring_DNAHashMismatch_TriggersDNASync is the REQUIRED TEST for AC5
// (Issue #2524): with the real wireDNAHashMismatchTrigger, a heartbeat whose
// aggregate root differs from the expected hash publishes exactly one sync_dna
// command for that steward, and a matching root publishes none.
func TestServerWiring_DNAHashMismatch_TriggersDNASync(t *testing.T) {
	cp := &testDNAWiringControlPlane{}
	heartbeatSvc, pub := newDNAWiringServices(t, cp)
	wireDNAHashMismatchTrigger(logging.NewNoopLogger(), heartbeatSvc, pub)

	const stewardID = "steward-wiring-ac5"
	expectedRoot := sdna.FragmentHash([]byte("expected"))

	heartbeatSvc.SetExpectedDNAHash(stewardID, expectedRoot)

	// Matching heartbeat — wiring must NOT publish a sync_dna command.
	require.NoError(t, cp.injectHeartbeat(context.Background(), &controlplaneTypes.Heartbeat{
		StewardID:        stewardID,
		Status:           controlplaneTypes.StatusHealthy,
		Timestamp:        time.Now(),
		DNAAggregateRoot: expectedRoot,
	}))
	assert.Empty(t, cp.syncDNAStewardIDs(),
		"matching DNA root must not trigger TriggerDNASync through server.go wiring")

	// Mismatching heartbeat — wiring must publish exactly one sync_dna command
	// addressed to the correct steward ID.
	require.NoError(t, cp.injectHeartbeat(context.Background(), &controlplaneTypes.Heartbeat{
		StewardID:        stewardID,
		Status:           controlplaneTypes.StatusHealthy,
		Timestamp:        time.Now(),
		DNAAggregateRoot: sdna.FragmentHash([]byte("diverged")),
	}))

	ids := cp.syncDNAStewardIDs()
	require.Len(t, ids, 1,
		"mismatching DNA root must trigger exactly one TriggerDNASync call through server.go wiring")
	assert.Equal(t, stewardID, ids[0],
		"TriggerDNASync must target the steward whose root diverged")
}

// TestServerWiring_PostFullSyncHeartbeat_NoResync verifies that after a full
// sync of decoder-shaped DNA, heartbeats carrying the steward-computed root of
// the same fragments do not request another full sync.
func TestServerWiring_PostFullSyncHeartbeat_NoResync(t *testing.T) {
	f := newPostSyncFixture(t)

	for i := 0; i < 3; i++ {
		sendStewardHeartbeat(t, f.cp, f.stewardID, f.frags)
		assert.Empty(t, f.cp.syncDNAStewardIDs(),
			"heartbeat %d after a full sync of the same fragments must not request another sync", i)
	}
}

// TestServerWiring_ChangedRoot_TriggersOneSync verifies that a heartbeat whose
// root reflects changed fragments requests exactly one full sync, and that
// syncing the changed fragments closes the loop.
func TestServerWiring_ChangedRoot_TriggersOneSync(t *testing.T) {
	t.Parallel()
	f := newPostSyncFixture(t)

	changed := validDNA(f.stewardID, 2).GetFragments()
	require.NotEqual(t, stewardRoot(t, f.frags), stewardRoot(t, changed))

	sendStewardHeartbeat(t, f.cp, f.stewardID, changed)
	ids := f.cp.syncDNAStewardIDs()
	require.Len(t, ids, 1, "a changed root must request exactly one full sync")
	assert.Equal(t, f.stewardID, ids[0])

	requireFullSync(t, f.svc, decodedDNA(f.stewardID, changed))
	sendStewardHeartbeat(t, f.cp, f.stewardID, changed)
	assert.Len(t, f.cp.syncDNAStewardIDs(), 1,
		"after syncing the changed fragments, their root must not request another sync")
}

// TestServerWiring_FullSyncNotStored_RequestsAgain verifies the wiring of the hook for a full
// sync whose store write failed: the root that was expected before requests a sync too.
func TestServerWiring_FullSyncNotStored_RequestsAgain(t *testing.T) {
	f := newPostSyncFixture(t)
	sendStewardHeartbeat(t, f.cp, f.stewardID, f.frags)
	require.Empty(t, f.cp.syncDNAStewardIDs(), "precondition: the synced root is expected")

	require.NoError(t, f.storage.Close(), "a write of a closed store fails")
	requireFullSync(t, f.svc, decodedDNA(f.stewardID, validDNA(f.stewardID, 2).GetFragments()))

	sendStewardHeartbeat(t, f.cp, f.stewardID, f.frags)
	assert.Equal(t, []string{f.stewardID}, f.cp.syncDNAStewardIDs())
}

// TestServerWiring_StewardRegisteredAfterStart_GetsOneFullSync is the REQUIRED
// TEST for a steward that registers after the controller started: the mismatch
// trigger and post-sync hook are wired as server startup wires them, with no
// warm-up, and the steward registers afterwards, so the heartbeat service holds
// no expected root for it. Its first heartbeat carrying a well-formed root must
// request exactly one full sync; once that sync has set the expected root,
// heartbeats with the same root request nothing more.
func TestServerWiring_StewardRegisteredAfterStart_GetsOneFullSync(t *testing.T) {
	logger := logging.NewNoopLogger()
	cp := &testDNAWiringControlPlane{}
	heartbeatSvc, pub := newDNAWiringServices(t, cp)
	svc := newDurableControllerService(t, logger)

	wireDNAHashMismatchTrigger(logger, heartbeatSvc, pub)
	wirePostDNASyncExpectedHash(logger, svc, heartbeatSvc)

	const stewardID = "steward-late-registration"
	require.NoError(t, svc.RegisterSteward(stewardID, "tenant-1", "", "active"))
	frags := validDNA(stewardID, 1).GetFragments()

	sendStewardHeartbeat(t, cp, stewardID, frags)
	ids := cp.syncDNAStewardIDs()
	require.Len(t, ids, 1,
		"the first heartbeat with a root from a never-synced steward must request exactly one full sync")
	assert.Equal(t, stewardID, ids[0])

	requireFullSync(t, svc, decodedDNA(stewardID, frags))
	for i := 0; i < 2; i++ {
		sendStewardHeartbeat(t, cp, stewardID, frags)
		assert.Len(t, cp.syncDNAStewardIDs(), 1,
			"heartbeat %d with the synced root must not request another sync", i)
	}
}

func TestExpectedDNAHash(t *testing.T) {
	frags := validDNA("steward-expected", 1).GetFragments()
	fragRoot, err := sdna.FragmentsAggregateRoot(frags)
	require.NoError(t, err)

	t.Run("fragments win over claimed manifest and root", func(t *testing.T) {
		otherRoot := sdna.FragmentHash([]byte("claimed"))
		dna := &commonpb.DNA{
			Id:            "steward-expected",
			Fragments:     frags,
			AggregateRoot: otherRoot,
			Manifest: []*commonpb.ManifestEntry{
				{FragmentId: "hostname", FragmentHash: sdna.FragmentHash([]byte("forged"))},
			},
		}
		contentHash, err := fleetStorage.ContentHash(dna)
		require.NoError(t, err)
		require.NotEqual(t, fragRoot, contentHash, "fixture must make ContentHash differ from the fragment root")

		got, err := expectedDNAHash(dna)
		require.NoError(t, err)
		assert.Equal(t, fragRoot, got)
	})

	t.Run("decoder-shaped DNA", func(t *testing.T) {
		got, err := expectedDNAHash(decodedDNA("steward-expected", frags))
		require.NoError(t, err)
		assert.Equal(t, fragRoot, got)
		assert.Equal(t, stewardRoot(t, frags), got, "must equal the root the steward computes")
	})

	t.Run("no fragments falls back to ContentHash", func(t *testing.T) {
		dna := &commonpb.DNA{Id: "steward-legacy", ConfigHash: "cfg", SyncFingerprint: "fp"}
		want, err := fleetStorage.ContentHash(dna)
		require.NoError(t, err)
		got, err := expectedDNAHash(dna)
		require.NoError(t, err)
		assert.Equal(t, want, got)
	})
}

// TestWarmExpectedDNAHashes_UsesFragmentRoot models a controller restart: the
// full sync is stored by one ControllerService, and a second one on the same
// durable storage, which never saw the steward, warms the expected hashes. The
// steward-computed root must match the warmed value, and a different root must
// request one sync.
func TestWarmExpectedDNAHashes_UsesFragmentRoot(t *testing.T) {
	logger := logging.NewNoopLogger()
	cp := &testDNAWiringControlPlane{}
	heartbeatSvc, pub := newDNAWiringServices(t, cp)
	mgr := newDurableFleetStorage(t, logger)

	const stewardID = "steward-warm"
	beforeRestart := service.NewControllerServiceWithStorage(logger, mgr)
	require.NoError(t, beforeRestart.RegisterSteward(stewardID, "tenant-1", "", "active"))
	frags := validDNA(stewardID, 1).GetFragments()
	requireFullSync(t, beforeRestart, decodedDNA(stewardID, frags))

	afterRestart := service.NewControllerServiceWithStorage(logger, mgr)
	var stored *commonpb.DNA
	for _, st := range afterRestart.ListFleetStewards(ctxkeys.WithSystem(context.Background())) {
		if st.ID == stewardID {
			stored = st.DNA
		}
	}
	require.Len(t, stored.GetFragments(), len(frags),
		"the restarted controller must read the synced fragments back from durable storage")

	warmExpectedDNAHashes(logger, afterRestart, heartbeatSvc)
	wireDNAHashMismatchTrigger(logger, heartbeatSvc, pub)

	sendStewardHeartbeat(t, cp, stewardID, frags)
	assert.Empty(t, cp.syncDNAStewardIDs(), "the steward-computed root must match the warmed expected hash")

	require.NoError(t, cp.injectHeartbeat(context.Background(), &controlplaneTypes.Heartbeat{
		StewardID:        stewardID,
		Status:           controlplaneTypes.StatusHealthy,
		Timestamp:        time.Now(),
		DNAAggregateRoot: sdna.FragmentHash([]byte("different")),
	}))
	ids := cp.syncDNAStewardIDs()
	require.Len(t, ids, 1, "a different valid root must request exactly one sync")
	assert.Equal(t, stewardID, ids[0])
}

// newLateRegistrationFixture wires a controller as server startup wires it, with
// no warm-up, and registers one steward afterwards, so the heartbeat service
// holds no expected root for it.
func newLateRegistrationFixture(t *testing.T, stewardID string) (*testDNAWiringControlPlane, *service.ControllerService) {
	t.Helper()
	logger := logging.NewNoopLogger()
	cp := &testDNAWiringControlPlane{}
	heartbeatSvc, pub := newDNAWiringServices(t, cp)
	svc := newDurableControllerService(t, logger)

	wireDNAHashMismatchTrigger(logger, heartbeatSvc, pub)
	wirePostDNASyncExpectedHash(logger, svc, heartbeatSvc)

	require.NoError(t, svc.RegisterSteward(stewardID, "tenant-1", "", "active"))
	return cp, svc
}

// TestServerWiring_RejectedFullSync_DoesNotRequestEveryHeartbeat is the
// REQUIRED TEST for a rejected full sync: the integrity check rejects a
// degenerate snapshot and sets no expected root, yet heartbeats with the same
// root inside the default interval request no further sync.
func TestServerWiring_RejectedFullSync_DoesNotRequestEveryHeartbeat(t *testing.T) {
	const stewardID = "steward-rejected-sync"
	cp, svc := newLateRegistrationFixture(t, stewardID)
	frags := validDNA(stewardID, 1).GetFragments()

	sendStewardHeartbeat(t, cp, stewardID, frags)
	require.Len(t, cp.syncDNAStewardIDs(), 1,
		"the first heartbeat with a root from a never-synced steward must request one full sync")

	status, err := svc.SyncDNA(context.Background(), &commonpb.DNA{Id: stewardID})
	require.NoError(t, err)
	require.Equal(t, "DNA rejected: degenerate snapshot (missing core identity fields)", status.Message,
		"the snapshot must take the integrity-rejection branch")

	for i := 0; i < 5; i++ {
		sendStewardHeartbeat(t, cp, stewardID, frags)
		assert.Len(t, cp.syncDNAStewardIDs(), 1,
			"heartbeat %d with the same root after a rejected sync must not request another sync", i)
	}
}

// TestServerWiring_HeartbeatsDuringFullSync_SendOneRequest is the REQUIRED
// TEST for heartbeats that arrive while a requested full sync is running: they
// carry the same root and request nothing more, and once the sync succeeds the
// steward is compared against the expected root as before.
func TestServerWiring_HeartbeatsDuringFullSync_SendOneRequest(t *testing.T) {
	const stewardID = "steward-sync-in-flight"
	cp, svc := newLateRegistrationFixture(t, stewardID)
	frags := validDNA(stewardID, 1).GetFragments()

	sendStewardHeartbeat(t, cp, stewardID, frags)
	require.Len(t, cp.syncDNAStewardIDs(), 1)

	for i := 0; i < 3; i++ {
		sendStewardHeartbeat(t, cp, stewardID, frags)
		assert.Len(t, cp.syncDNAStewardIDs(), 1,
			"heartbeat %d before the full sync completes must not request another sync", i)
	}

	requireFullSync(t, svc, decodedDNA(stewardID, frags))
	for i := 0; i < 2; i++ {
		sendStewardHeartbeat(t, cp, stewardID, frags)
		assert.Len(t, cp.syncDNAStewardIDs(), 1,
			"heartbeat %d with the synced root must not request another sync", i)
	}
}
