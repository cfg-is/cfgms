// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	commonpb "github.com/cfgis/cfgms/api/proto/common"
	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/controller/commands"
	fleetStorage "github.com/cfgis/cfgms/features/controller/fleet/storage"
	"github.com/cfgis/cfgms/features/controller/heartbeat"
	"github.com/cfgis/cfgms/features/controller/service"
	controllerTransport "github.com/cfgis/cfgms/features/controller/transport"
	"github.com/cfgis/cfgms/features/steward/client"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/features/steward/dna"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	pkgdna "github.com/cfgis/cfgms/pkg/dna"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration/identity"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	"github.com/cfgis/cfgms/pkg/testing/dnasnapshot"
	"github.com/cfgis/cfgms/pkg/transport/tenantqueue"
)

// dnaWait bounds the waits of these tests, except the start of a steward, which has
// lifecycleConnectBound. None of them is expected to take it.
const dnaWait = 30 * time.Second

const (
	olderPrefix     = "older-"
	heartbeatSeqKey = "test_seq"
	// refusedDNALog is what the controller service logs when the integrity check
	// refuses a snapshot, whichever way the snapshot reached it.
	refusedDNALog   = "dna_integrity_rejected"
	publishedDNALog = "Published DNA fragment update"
	// initialDNALog is logged when the first publish of a start has returned.
	initialDNALog = "Initial DNA snapshot published"
	// skippedSyncLog is logged when the configuration fetched on connect was not applied.
	skippedSyncLog = "On-connect config sync skipped"
)

// messageCounter is a logger that counts its Info and Warn messages.
type messageCounter struct {
	logging.Logger
	mu     sync.Mutex
	counts map[string]int
	onWarn func(msg string)
}

func newMessageCounter() *messageCounter {
	return &messageCounter{Logger: logging.NewNoopLogger(), counts: map[string]int{}}
}

func (l *messageCounter) add(msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.counts[msg]++
}

func (l *messageCounter) Info(msg string, _ ...interface{}) { l.add(msg) }

func (l *messageCounter) Warn(msg string, _ ...interface{}) {
	l.add(msg)
	if l.onWarn != nil {
		l.onWarn(msg)
	}
}

func (l *messageCounter) count(msg string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.counts[msg]
}

// heartbeatObserver is the real control plane provider, with a note of each
// heartbeat taken after its subscriber has handled it.
type heartbeatObserver struct {
	*grpcCP.Provider
	handled func(*cpTypes.Heartbeat)
}

func (o heartbeatObserver) SubscribeHeartbeats(ctx context.Context, handler controlplaneInterfaces.HeartbeatHandler) error {
	return o.Provider.SubscribeHeartbeats(ctx, func(ctx context.Context, hb *cpTypes.Heartbeat) error {
		err := handler(ctx, hb)
		o.handled(hb)
		return err
	})
}

// dnaController is the controller side of a steward start: the lifecycle server
// with DNA on durable storage, the heartbeat service and the signed sync_dna
// command, wired as features/controller/server/server.go wires them.
type dnaController struct {
	*lifecycleHarness
	svc     *service.ControllerService
	pub     *commands.Publisher
	signing signingCert
	bundle  approvedRegistration
	seeded  *commonpb.DNA

	mu           sync.Mutex
	syncs        []bool // of each snapshot the service decided on, in order: accepted
	dnaEvents    int
	syncRequests int
	syncCommands []string // of the requested sync_dna commands
	decided      int      // DNA change events the service answered
	applyDecided int      // of those, the ones that followed a configuration apply
	heartbeats   int
	handledSeqs  map[string]bool
	failures     []string
}

// newDNAController starts the controller, registers the steward and stores the
// record seed describes, with every slow fact marked as older.
func newDNAController(t *testing.T, seed ...*commonpb.Fragment) *dnaController {
	t.Helper()
	shortAdmissionWindow(t)
	h, address, serverCertPEM := newLifecycleServer(t, "issue", 3*time.Hour)
	c := &dnaController{lifecycleHarness: h, handledSeqs: map[string]bool{}}
	ctx := ctxkeys.WithSystem(context.Background())
	stewardID := h.ks.DeviceID()

	fleetCfg := fleetStorage.DefaultConfig()
	fleetCfg.DataDir = t.TempDir()
	fleetCfg.EnableDeduplication = false
	fleet, err := fleetStorage.NewManager(fleetCfg, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = fleet.Close() })
	svcLog := newMessageCounter()
	svcLog.onWarn = func(msg string) {
		if msg == refusedDNALog {
			c.recordSync(false)
		}
	}
	c.svc = service.NewControllerServiceWithStorage(svcLog, fleet)
	require.NoError(t, c.svc.RegisterSteward(stewardID, lifecycleTenant, "localhost:4433", "connected"))

	storage := pkgtesting.SetupTestStorage(t)
	require.NoError(t, storage.GetTenantStore().CreateTenant(ctx,
		&business.TenantData{ID: lifecycleTenant, Name: lifecycleTenant, Status: business.TenantStatusActive}))
	h.endpoint.controllerSvc = c.svc
	h.endpoint.configSvc = service.NewConfigurationServiceV2(logging.NewNoopLogger(), storage, c.svc)
	h.endpoint.dnaHandler.Store(controllerTransport.NewDNAHandler(logging.NewNoopLogger(), tenantqueue.NewTenantQueue(), c.svc))

	c.signing = newSigningCert(t, h.controller.certMgr, "signing-dna")
	c.pub, err = commands.New(&commands.Config{ControlPlane: h.server, Signer: c.signing.signer, Logger: logging.NewNoopLogger()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.pub.Stop(context.Background()) })

	heartbeats, err := heartbeat.New(&heartbeat.Config{
		ControlPlane:     heartbeatObserver{Provider: h.server, handled: c.recordHeartbeat},
		HeartbeatTimeout: time.Minute,
		CheckInterval:    time.Minute,
		Logger:           logging.NewNoopLogger(),
	})
	require.NoError(t, err)
	require.NoError(t, heartbeats.Start(context.Background()))
	t.Cleanup(func() { _ = heartbeats.Stop(context.Background()) })
	heartbeats.SetOnDNAHashMismatch(func(id string) {
		c.mu.Lock()
		c.syncRequests++
		c.mu.Unlock()
		commandID, err := c.pub.TriggerDNASync(context.Background(), id)
		if err != nil {
			c.fail("trigger sync_dna: " + err.Error())
			return
		}
		c.mu.Lock()
		c.syncCommands = append(c.syncCommands, commandID)
		c.mu.Unlock()
	})
	c.svc.SetPostDNASyncHook(func(id string, synced *commonpb.DNA) {
		root, err := pkgdna.FragmentsAggregateRoot(synced.GetFragments())
		if err != nil {
			c.fail("aggregate root: " + err.Error())
			return
		}
		heartbeats.SetExpectedDNAHash(id, root)
		c.recordSync(true)
	})
	require.NoError(t, h.server.SubscribeEvents(context.Background(), nil, c.handleDNAEvent))

	c.seeded = olderRecord(t, stewardID, seed...)
	c.storeOlderRecord(t)

	c.bundle = lifecycleBundle(t, h.controller, h.ks, address, serverCertPEM, time.Minute, 29*24*time.Hour)
	// The control plane keys a connection on the certificate's common name, the
	// device ID, so the registration names the steward by it.
	c.bundle.StewardID = stewardID
	c.bundle.SigningCertPEMs = []string{c.signing.pem()}
	return c
}

// storeOlderRecord makes the older record the stored one.
func (c *dnaController) storeOlderRecord(t *testing.T) {
	t.Helper()
	before := len(c.syncResults())
	res, err := c.svc.SyncDNA(ctxkeys.WithSystem(context.Background()), proto.Clone(c.seeded).(*commonpb.DNA))
	require.NoError(t, err)
	require.Equal(t, "DNA synchronized", res.Message)
	require.Equal(t, []bool{true}, c.syncResults()[before:])
}

// olderRecord is a complete record of this host as an earlier collection could
// have left it: every software and security fact differs from what the steward
// will collect. extra replaces or adds fragments.
func olderRecord(t *testing.T, stewardID string, extra ...*commonpb.Fragment) *commonpb.DNA {
	t.Helper()
	snap, err := dnasnapshot.Load(dnaSnapshotFixturePath)
	require.NoError(t, err)
	older := func(in map[string]string) map[string]string {
		out := make(map[string]string, len(in))
		for k, v := range in {
			out[k] = olderPrefix + v
		}
		return out
	}
	collector := dna.NewCollector(logging.NewNoopLogger(),
		dna.WithHardwareCollector(dnasnapshot.NewHardwareCollector(snap.Hardware)),
		dna.WithSoftwareCollector(dnasnapshot.NewSoftwareCollector(older(snap.Software))),
		dna.WithNetworkCollector(dnasnapshot.NewNetworkCollector(snap.Network)),
		dna.WithSecurityCollector(dnasnapshot.NewSecurityCollector(older(snap.Security))),
	)
	defer collector.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), dnaWait)
	defer cancel()
	_, err = collector.Collect(ctx)
	require.NoError(t, err)
	collector.WaitForBackground(ctx)
	require.False(t, collector.SlowCollectedAt().IsZero())
	full, err := collector.Collect(ctx)
	require.NoError(t, err)

	fragments := slices.DeleteFunc(full.Fragments, func(f *commonpb.Fragment) bool {
		return slices.ContainsFunc(extra, func(e *commonpb.Fragment) bool { return e.FragmentId == f.FragmentId })
	})
	fragments = append(fragments, extra...)
	return &commonpb.DNA{
		Id:             stewardID,
		Fragments:      fragments,
		AttributeCount: int32(len(pkgdna.FlattenFragments(fragments))), // #nosec G115 -- a test record
	}
}

func (c *dnaController) fail(msg string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failures = append(c.failures, msg)
}

func (c *dnaController) recordSync(accepted bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.syncs = append(c.syncs, accepted)
}

func (c *dnaController) recordHeartbeat(hb *cpTypes.Heartbeat) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.heartbeats++
	if seq, ok := hb.Metrics[heartbeatSeqKey]; ok {
		c.handledSeqs[fmt.Sprint(seq)] = true
	}
}

func (c *dnaController) syncResults() []bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.syncs)
}

// stewardSyncs is syncResults without the first seeded record.
func (c *dnaController) stewardSyncs() []bool { return c.syncResults()[1:] }

func (c *dnaController) counts() (dnaEvents, syncRequests, heartbeats int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dnaEvents, c.syncRequests, c.heartbeats
}

// dnaMark is a point in what the controller has received.
type dnaMark struct{ events, syncs, decided, applyDecided, heartbeats int }

func (c *dnaController) mark() dnaMark {
	c.mu.Lock()
	defer c.mu.Unlock()
	return dnaMark{c.dnaEvents, len(c.syncs), c.decided, c.applyDecided, c.heartbeats}
}

// settled reports whether nothing s sent since from is still on its way: each DNA
// event it published is answered, a heartbeat of it is handled and each sync_dna
// asked for has the steward's answer.
func (c *dnaController) settled(s *startedSteward, from dnaMark) bool {
	c.mu.Lock()
	decided, heartbeats := c.decided, c.heartbeats
	requests, commandIDs := c.syncRequests, slices.Clone(c.syncCommands)
	c.mu.Unlock()
	if decided-from.decided != s.log.count(publishedDNALog) || heartbeats == from.heartbeats || requests != len(commandIDs) {
		return false
	}
	return !slices.ContainsFunc(commandIDs, func(id string) bool { return c.endpoint.commandOutcome(id) == "" })
}

// onConnectSyncEnded reports whether the configuration sync s starts on connect has
// ended since from: its apply published DNA, or it was skipped, as when the fetch
// answers before the steward has its configuration executor.
func (c *dnaController) onConnectSyncEnded(s *startedSteward, from dnaMark) bool {
	return c.mark().applyDecided > from.applyDecided || s.log.count(skippedSyncLog) > 0
}

// handleDNAEvent gives the fragments of a DNA change event to the service, as
// Server.handleDNAEvent does; it leaves out the configuration hash.
func (c *dnaController) handleDNAEvent(ctx context.Context, event *cpTypes.Event) error {
	if event.Type != cpTypes.EventDNAChanged {
		return nil
	}
	c.mu.Lock()
	c.dnaEvents++
	c.mu.Unlock()
	fragments, err := eventFragments(event)
	if err != nil {
		c.fail("decode DNA event: " + err.Error())
		return err
	}
	res, err := c.svc.SyncDNA(ctx, &commonpb.DNA{
		Id:             event.StewardID,
		LastUpdated:    timestamppb.New(event.Timestamp),
		Fragments:      fragments,
		AttributeCount: int32(len(pkgdna.FlattenFragments(fragments))), // #nosec G115 -- a test record
	})
	switch {
	case err != nil:
		c.fail("sync DNA event: " + err.Error())
	case res.Code != commonpb.Status_OK:
		c.fail("sync DNA event: " + res.Message)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.decided++
	if hash, _ := event.Details["config_hash"].(string); hash != "" {
		c.applyDecided++
	}
	return err
}

// eventFragments decodes the fragments of a DNA change event. It is
// extractFragmentsFromDetails of features/controller/server, but fails on a
// fragment that does not decode.
func eventFragments(event *cpTypes.Event) ([]*commonpb.Fragment, error) {
	payload, err := json.Marshal(event.Details["dna"])
	if err != nil {
		return nil, err
	}
	var elements []json.RawMessage
	if err := json.Unmarshal(payload, &elements); err != nil {
		return nil, err
	}
	fragments := make([]*commonpb.Fragment, 0, len(elements))
	for _, element := range elements {
		fragment := &commonpb.Fragment{}
		if err := protojson.Unmarshal(element, fragment); err != nil {
			return nil, err
		}
		fragments = append(fragments, fragment)
	}
	return fragments, nil
}

// stored is the steward's durable DNA record.
func (c *dnaController) stored(t *testing.T) *commonpb.DNA {
	t.Helper()
	record, err := c.svc.GetStewardDNA(ctxkeys.WithSystem(context.Background()),
		&controllerpb.StewardRequest{StewardId: c.bundle.StewardID})
	require.NoError(t, err)
	require.NotNil(t, record)
	return record
}

func (c *dnaController) storedFacts(t *testing.T) map[string]string {
	t.Helper()
	return pkgdna.FlattenFragments(c.stored(t).Fragments)
}

// startedSteward is a steward running runControllerConnected.
type startedSteward struct {
	tc     *client.TransportClient
	log    *messageCounter
	cancel context.CancelFunc
	done   chan struct{}
}

// stop ends the steward and waits until runControllerConnected returned.
func (s *startedSteward) stop(t *testing.T) {
	t.Helper()
	s.cancel()
	select {
	case <-s.done:
	case <-time.After(dnaWait):
		t.Errorf("the steward did not stop:\n%s", allGoroutineStacks())
	}
}

// connectApproved is the connect of a first start: an approved registration.
func (c *dnaController) connectApproved(ctx context.Context, token, controllerURL string, trustSrc TrustSource,
	installCAPEM string, _ identity.KeyStore, publicBeta bool, logger logging.Logger) (*client.TransportClient, error) {
	return connectWithApprovedRegistration(ctx, c.bundle, c.dir, token, controllerURL, trustSrc, installCAPEM, "",
		stewardconfig.StewardConfig{}, publicBeta, logger)
}

// connectRestarted is the connect of a later start: the identity stored in c.dir.
func (c *dnaController) connectRestarted(ctx context.Context, token, controllerURL string, trustSrc TrustSource,
	_ string, _ identity.KeyStore, publicBeta bool, logger logging.Logger) (*client.TransportClient, error) {
	tc, err := tryReconnectWithStoredIdentity(ctx, c.dir, token, controllerURL, trustSrc,
		stewardconfig.StewardConfig{}, publicBeta, logger)
	if tc == nil && err == nil {
		return nil, errors.New("no stored identity to start from")
	}
	return tc, err
}

// startSteward runs the steward's controller-connected start against c with cf
// and returns once it is connected.
func startSteward(t *testing.T, c *dnaController, cf connectFuncT) *startedSteward {
	t.Helper()
	prev := certStoreDirResolver
	certStoreDirResolver = func() string { return c.dir }
	t.Cleanup(func() { certStoreDirResolver = prev })
	t.Setenv("CFGMS_STEWARD_DATA_DIR", t.TempDir())

	ctx, cancel := context.WithCancel(context.Background())
	s := &startedSteward{log: newMessageCounter(), cancel: cancel, done: make(chan struct{})}
	connected := make(chan *client.TransportClient, 1)
	connect := func(ctx context.Context, token, controllerURL string, trustSrc TrustSource, installCAPEM string,
		ks identity.KeyStore, publicBeta bool, logger logging.Logger) (*client.TransportClient, error) {
		tc, err := cf(ctx, token, controllerURL, trustSrc, installCAPEM, ks, publicBeta, logger)
		if err == nil {
			connected <- tc
		}
		return tc, err
	}
	latch := openTamperLatch(c.dir, s.log)
	var runErr error
	go func() {
		defer close(s.done)
		_, _, runErr = runControllerConnected(ctx, "tok", startupFacts{trustSrc: trustSourceCompileBaked},
			connect, latch, s.log)
	}()
	t.Cleanup(func() {
		s.stop(t)
		assert.NoError(t, runErr)
		c.mu.Lock()
		defer c.mu.Unlock()
		assert.Empty(t, c.failures, "the controller side handled everything it received")
	})
	select {
	case s.tc = <-connected:
	case <-time.After(lifecycleConnectBound):
		t.Fatalf("the steward did not connect:\n%s", allGoroutineStacks())
	}
	return s
}

// backgroundDNAPublishRunning reports whether a goroutine still waits for
// background runs, or publishes after one.
func backgroundDNAPublishRunning() bool {
	stacks := string(allGoroutineStacks())
	return strings.Contains(stacks, "(*TransportClient).publishAfterBackgroundRuns") ||
		strings.Contains(stacks, "(*TransportClient).StartBackgroundDNAPublish.func")
}

// awaitRefusedFirstPublish waits until the controller refused what the steward
// published since from and the steward's slow collection is running.
func awaitRefusedFirstPublish(t *testing.T, c *dnaController, g *gatedHostCollectors, from dnaMark) {
	t.Helper()
	select {
	case <-g.started:
	case <-time.After(dnaWait):
		t.Fatal("the slow collection did not start")
	}
	require.Eventually(t, func() bool {
		now := c.mark()
		return now.events > from.events && now.syncs > from.syncs
	}, dnaWait, 20*time.Millisecond, "the first snapshot reaches the controller")
	require.NotContains(t, c.syncResults()[from.syncs:], true, "a snapshot without os is refused")
}

// TestFirstCompleteDNA_StoredWhenBackgroundCollectionEnds: a restarted steward,
// its configuration unchanged, gets the facts of the slow collection into the
// record when that collection ends, without a refresh tick or a configuration
// push, and the controller then asks for nothing more.
func TestFirstCompleteDNA_StoredWhenBackgroundCollectionEnds(t *testing.T) {
	ciReportOnFailure(t)
	first := installGatedHostDNACollector(t)
	first.open()
	c := newDNAController(t)
	c.endpoint.serveConfig(t, c.signing.signer)

	// The first start leaves the identity and a complete record.
	start := c.mark()
	s := startSteward(t, c, c.connectApproved)
	require.Eventually(t, func() bool {
		return c.onConnectSyncEnded(s, start) && c.storedFacts(t)["os"] == first.software["os"] && s.log.count(initialDNALog) == 1 && c.settled(s, start)
	}, dnaWait, 50*time.Millisecond, "the first start stores a complete record")
	s.stop(t)
	// Nothing of the first start may land on the record put back below.
	require.Eventually(t, func() bool { return !backgroundDNAPublishRunning() && c.settled(s, start) },
		dnaWait, 20*time.Millisecond)

	c.storeOlderRecord(t)
	g := installGatedHostDNACollector(t)
	seeded := pkgdna.FlattenFragments(c.seeded.Fragments)
	require.True(t, strings.HasPrefix(seeded["os"], olderPrefix), "seeded os: %q", seeded["os"])
	restart := c.mark()
	s = startSteward(t, c, c.connectRestarted)
	awaitRefusedFirstPublish(t, c, g, restart)
	require.Eventually(t, func() bool {
		return c.onConnectSyncEnded(s, restart) &&
			s.log.count(initialDNALog) == 1 && c.settled(s, restart)
	}, dnaWait, 20*time.Millisecond, "everything sent without the slow facts is answered")
	require.NotContains(t, c.syncResults()[restart.syncs:], true, "a snapshot without os is refused")
	require.Equal(t, seeded, c.storedFacts(t), "the older record stays while the slow facts are missing")

	opened := c.mark()
	_, requests, _ := c.counts()
	g.open()
	require.Eventually(t, func() bool { return c.storedFacts(t)["os"] == g.software["os"] },
		dnaWait, 50*time.Millisecond, "the record gets the facts of the slow collection")
	require.Eventually(t, func() bool { return slices.Contains(c.syncResults()[opened.syncs:], true) },
		dnaWait, 20*time.Millisecond)
	stored := c.storedFacts(t)
	for key, old := range seeded {
		if collected, slow := strings.CutPrefix(old, olderPrefix); slow {
			assert.Equal(t, collected, stored[key], "slow fact %s", key)
		}
	}

	_, requestsStored, _ := c.counts()
	for i := range 3 {
		seq := fmt.Sprintf("after-%d", i)
		require.NoError(t, s.tc.SendHeartbeat(context.Background(), "healthy", map[string]string{heartbeatSeqKey: seq}))
		require.Eventually(t, func() bool {
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.handledSeqs[seq]
		}, dnaWait, 10*time.Millisecond, "the controller handled the heartbeat")
	}
	_, after, _ := c.counts()
	assert.Equal(t, requestsStored, after, "a heartbeat of the stored state asks for no sync_dna")
	assert.NotContains(t, c.syncResults()[opened.syncs:], false,
		"no snapshot is refused once the slow facts are there (sync_dna requests before: %d, after: %d)", requests, after)
}

// TestFirstCompleteDNA_StewardWorksWhileCollectionRuns: a running slow collection
// holds neither the control stream nor commands, and the older record stays whole.
func TestFirstCompleteDNA_StewardWorksWhileCollectionRuns(t *testing.T) {
	ciReportOnFailure(t)
	g := installGatedHostDNACollector(t)
	c := newDNAController(t)
	s := startSteward(t, c, c.connectApproved)
	awaitRefusedFirstPublish(t, c, g, dnaMark{syncs: 1})

	require.Eventually(t, s.tc.ControlStreamConnected, dnaWait, 20*time.Millisecond)
	require.Eventually(t, func() bool { _, _, beats := c.counts(); return beats > 0 },
		dnaWait, 20*time.Millisecond, "a heartbeat arrives")

	decided := len(c.stewardSyncs())
	commandID, err := c.pub.TriggerDNASync(context.Background(), c.bundle.StewardID)
	require.NoError(t, err)
	require.Eventually(t, func() bool { return c.endpoint.commandOutcome(commandID) != "" },
		dnaWait, 20*time.Millisecond, "the steward answers the command")
	require.Equal(t, "completed", c.endpoint.commandOutcome(commandID))
	require.Greater(t, len(c.stewardSyncs()), decided, "the command's snapshot reached the controller")
	assert.NotContains(t, c.stewardSyncs(), true)
	require.Zero(t, g.opened.Load(), "the slow collection is still running")

	stored := map[string][]byte{}
	for _, fragment := range c.stored(t).Fragments {
		stored[fragment.FragmentId] = fragment.CanonicalBytes
	}
	for _, fragment := range c.seeded.Fragments {
		assert.Equal(t, string(fragment.CanonicalBytes), string(stored[fragment.FragmentId]),
			"fragment %s of the older record", fragment.FragmentId)
	}
}

// TestFirstCompleteDNA_ClosedConnectionPublishesNothing: the publish that waits
// for the slow collection ends with its connection.
func TestFirstCompleteDNA_ClosedConnectionPublishesNothing(t *testing.T) {
	t.Run("the steward stops", func(t *testing.T) {
		ciReportOnFailure(t)
		g := installGatedHostDNACollector(t)
		c := newDNAController(t)
		s := startSteward(t, c, c.connectApproved)
		awaitRefusedFirstPublish(t, c, g, dnaMark{syncs: 1})
		require.Eventually(t, backgroundDNAPublishRunning, dnaWait, 20*time.Millisecond,
			"the publish waits for the slow collection")

		s.stop(t)
		events, _, _ := c.counts()
		decided := len(c.syncResults())
		require.Eventually(t, func() bool { return !backgroundDNAPublishRunning() }, dnaWait, 20*time.Millisecond,
			"the waiting publish ends")
		select {
		case <-g.ended:
		case <-time.After(dnaWait):
			t.Fatal("the slow collection did not end with the connection")
		}
		after, _, _ := c.counts()
		assert.Equal(t, events, after, "no DNA event arrives after the stop")
		assert.Len(t, c.syncResults(), decided, "no snapshot arrives after the stop")
		// A publish on a closed connection is queued, which the controller cannot see.
		assert.Equal(t, 1, s.log.count(publishedDNALog), "the steward published once")
	})

	// The report-only links of a process share one collector, which a
	// disconnect does not stop.
	t.Run("a report-only link closes and its collector goes on", func(t *testing.T) {
		g := installGatedHostDNACollector(t)
		resetReportOnlyDNA(t)
		f := newROFixture(t, trustSourceCompileBaked)
		tc := connectRO(t, f, trustSourceCompileBaked)
		awaitDNAEvent(t, f.srv)
		require.Eventually(t, backgroundDNAPublishRunning, dnaWait, 20*time.Millisecond,
			"the publish waits for the slow collection")

		ctx, cancel := context.WithTimeout(context.Background(), dnaWait)
		defer cancel()
		require.NoError(t, tc.Disconnect(ctx))
		require.Eventually(t, func() bool { return !backgroundDNAPublishRunning() }, dnaWait, 20*time.Millisecond,
			"the waiting publish ends with the disconnect, before the collection does")

		g.open()
		collector := reportOnlyHostFacts(logging.NewNoopLogger())
		collector.collector.WaitForBackground(ctx)
		require.False(t, collector.collector.SlowCollectedAt().IsZero(), "the shared collection ran to its end")
		require.Eventually(t, func() bool { return f.srv.reg.Count() == 0 }, dnaWait, 20*time.Millisecond)
		assert.Empty(t, f.srv.events, "no second DNA event")
	})
}

// resetReportOnlyDNA gives the test its own shared report-only collector, stopped
// and replaced by the earlier one on cleanup.
func resetReportOnlyDNA(t *testing.T) {
	t.Helper()
	swap := func(next *dnaCollectorAdapter) *dnaCollectorAdapter {
		reportOnlyDNAMu.Lock()
		defer reportOnlyDNAMu.Unlock()
		prev := reportOnlyDNA
		reportOnlyDNA = next
		return prev
	}
	prev := swap(nil)
	t.Cleanup(func() {
		if own := swap(prev); own != nil {
			own.stop()
		}
	})
}

// awaitDNAEvent returns the facts of the next DNA change event srv receives.
func awaitDNAEvent(t *testing.T, srv *roServer) map[string]string {
	t.Helper()
	deadline := time.After(dnaWait)
	for {
		select {
		case event := <-srv.events:
			if event.Type != cpTypes.EventDNAChanged {
				continue
			}
			fragments, err := eventFragments(event)
			require.NoError(t, err)
			return pkgdna.FlattenFragments(fragments)
		case <-deadline:
			t.Fatal("no DNA event reached the controller")
		}
	}
}

// TestReportOnlyLink_PublishesCompleteDNA: a report-only link publishes again
// when the slow collection ends.
func TestReportOnlyLink_PublishesCompleteDNA(t *testing.T) {
	g := installGatedHostDNACollector(t)
	resetReportOnlyDNA(t)
	f := newROFixture(t, trustSourceCompileBaked)
	connectRO(t, f, trustSourceCompileBaked)
	require.NotContains(t, awaitDNAEvent(t, f.srv), "os", "the first snapshot lacks the slow facts")

	g.open()
	assert.Equal(t, g.software["os"], awaitDNAEvent(t, f.srv)["os"])
}
