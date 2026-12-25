// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package fleet_test

import (
	"context"
	"crypto/tls"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/fleet"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	grpcCP "github.com/cfgis/cfgms/pkg/controlplane/providers/grpc"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	quictransport "github.com/cfgis/cfgms/pkg/transport/quic"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

func newStewardStore(t *testing.T) business.StewardStore {
	t.Helper()
	store := pkgtesting.SetupTestStorage(t).GetStewardStore()
	require.NotNil(t, store)
	return store
}

// failingReadStore is a real StewardStore whose reads fail, to drive the
// fail-closed paths.
type failingReadStore struct{ business.StewardStore }

func (failingReadStore) GetSteward(context.Context, string) (*business.StewardRecord, error) {
	return nil, errors.New("store unavailable")
}

func registerSteward(t *testing.T, store business.StewardStore, id string, status business.StewardStatus) {
	t.Helper()
	require.NoError(t, store.RegisterSteward(context.Background(), &business.StewardRecord{
		ID: id, TenantID: "tenant-a", Hostname: id, Platform: "linux", Status: status,
		RegisteredAt: time.Now(), LastSeen: time.Now(),
	}))
}

func setStatus(t *testing.T, store business.StewardStore, id string, to business.StewardStatus, from ...business.StewardStatus) {
	t.Helper()
	ok, err := store.TransitionStewardStatus(context.Background(), id, to, from...)
	require.NoError(t, err)
	require.True(t, ok)
}

func TestIsLockedDown_TrueOnlyForTampered(t *testing.T) {
	store := newStewardStore(t)
	ld := fleet.NewLockdown(store, logging.NewNoopLogger())
	ctx := context.Background()

	statuses := []business.StewardStatus{
		business.StewardStatusRegistered, business.StewardStatusActive, business.StewardStatusLost,
		business.StewardStatusTampered,
	}
	for _, st := range statuses {
		id := "s-" + string(st)
		registerSteward(t, store, id, st)
		locked, err := ld.IsLockedDown(ctx, id)
		require.NoError(t, err)
		assert.Equal(t, st == business.StewardStatusTampered, locked, "status %s", st)
	}
}

func TestIsLockedDown_FailsClosed(t *testing.T) {
	ctx := context.Background()

	t.Run("unknown steward", func(t *testing.T) {
		ld := fleet.NewLockdown(newStewardStore(t), logging.NewNoopLogger())
		locked, err := ld.IsLockedDown(ctx, "nobody")
		require.Error(t, err)
		assert.True(t, locked)
	})

	t.Run("store error", func(t *testing.T) {
		store := newStewardStore(t)
		registerSteward(t, store, "s1", business.StewardStatusActive)
		ld := fleet.NewLockdown(failingReadStore{store}, logging.NewNoopLogger())
		locked, err := ld.IsLockedDown(ctx, "s1")
		require.Error(t, err)
		assert.True(t, locked)
	})

	t.Run("no store", func(t *testing.T) {
		locked, err := fleet.NewLockdown(nil, logging.NewNoopLogger()).IsLockedDown(ctx, "s1")
		require.Error(t, err)
		assert.True(t, locked)
	})
}

// A transition made through the shared store is seen by every Lockdown (every
// controller node) on its very next call: nothing is cached.
func TestIsLockedDown_TransitionVisibleToOtherNodeImmediately(t *testing.T) {
	store := newStewardStore(t)
	registerSteward(t, store, "s1", business.StewardStatusActive)
	nodeA := fleet.NewLockdown(store, logging.NewNoopLogger())
	nodeB := fleet.NewLockdown(store, logging.NewNoopLogger())
	ctx := context.Background()

	locked, err := nodeB.IsLockedDown(ctx, "s1")
	require.NoError(t, err)
	require.False(t, locked)

	setStatus(t, store, "s1", business.StewardStatusTampered, business.StewardStatusActive)
	for _, n := range []*fleet.Lockdown{nodeA, nodeB} {
		locked, err = n.IsLockedDown(ctx, "s1")
		require.NoError(t, err)
		assert.True(t, locked)
	}

	setStatus(t, store, "s1", business.StewardStatusActive, business.StewardStatusTampered)
	locked, err = nodeB.IsLockedDown(ctx, "s1")
	require.NoError(t, err)
	assert.False(t, locked)
}

// --- send on connect, over a real control channel ---

type tamperRecorder struct {
	mu  sync.Mutex
	got []bool
}

func (r *tamperRecorder) hooks() interfaces.InboundHooks {
	return interfaces.InboundHooks{OnTamperState: func(locked bool) {
		r.mu.Lock()
		r.got = append(r.got, locked)
		r.mu.Unlock()
	}}
}

func (r *tamperRecorder) snapshot() []bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]bool(nil), r.got...)
}

type testPKI struct {
	ca        *cert.CA
	caPEM     []byte
	serverTLS *tls.Config
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	ca, err := cert.NewCA(&cert.CAConfig{Organization: "CFGMS Test", Country: "US", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(nil))
	caPEM, err := ca.GetCACertificate()
	require.NoError(t, err)
	sc, err := ca.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName: "localhost", DNSNames: []string{"localhost"}, ValidityDays: 1, KeySize: 2048,
	})
	require.NoError(t, err)
	serverTLS, err := cert.CreateServerTLSConfig(sc.CertificatePEM, sc.PrivateKeyPEM, caPEM, tls.VersionTLS13)
	require.NoError(t, err)
	serverTLS.NextProtos = []string{quictransport.ALPNProtocol}
	return &testPKI{ca: ca, caPEM: caPEM, serverTLS: serverTLS}
}

func (p *testPKI) clientTLS(t *testing.T, id string) *tls.Config {
	t.Helper()
	cc, err := p.ca.GenerateClientCertificate(&cert.ClientCertConfig{CommonName: id, ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	cfg, err := cert.CreateClientTLSConfig(cc.CertificatePEM, cc.PrivateKeyPEM, p.caPEM, "localhost", tls.VersionTLS13)
	require.NoError(t, err)
	cfg.NextProtos = []string{quictransport.ALPNProtocol}
	return cfg
}

// newServer starts a real server-mode provider with the lockdown hook wired the
// way the controller server wires it.
func newServer(t *testing.T, pki *testPKI, ld *fleet.Lockdown) (*grpcCP.Provider, registry.Registry) {
	t.Helper()
	reg := registry.NewRegistry()
	server := grpcCP.New(grpcCP.ModeServer, grpcCP.WithOnConnectHook(ld))
	ld.SetSender(server)
	require.NoError(t, server.Initialize(context.Background(), map[string]interface{}{
		"mode": "server", "addr": "127.0.0.1:0", "tls_config": pki.serverTLS, "registry": reg,
	}))
	require.NoError(t, server.Start(context.Background()))
	t.Cleanup(server.ForceStop)
	return server, reg
}

func connect(t *testing.T, pki *testPKI, server *grpcCP.Provider, reg registry.Registry, id string, rec *tamperRecorder) *grpcCP.Provider {
	t.Helper()
	client := grpcCP.New(grpcCP.ModeClient)
	client.SetInboundHooks(rec.hooks())
	require.NoError(t, client.Initialize(context.Background(), map[string]interface{}{
		"mode": "client", "addr": server.ListenAddr(), "tls_config": pki.clientTLS(t, id), "steward_id": id,
	}))
	require.NoError(t, client.Start(context.Background()))
	t.Cleanup(func() { _ = client.Stop(context.Background()) })
	require.Eventually(t, func() bool { _, ok := reg.Get(id); return ok }, 5*time.Second, 10*time.Millisecond)
	return client
}

func TestTamperStateSentOnConnect(t *testing.T) {
	pki := newTestPKI(t)
	store := newStewardStore(t)
	registerSteward(t, store, "s-tampered", business.StewardStatusTampered)
	registerSteward(t, store, "s-active", business.StewardStatusActive)
	server, reg := newServer(t, pki, fleet.NewLockdown(store, logging.NewNoopLogger()))

	tampered, active := &tamperRecorder{}, &tamperRecorder{}
	connect(t, pki, server, reg, "s-tampered", tampered)
	connect(t, pki, server, reg, "s-active", active)

	require.Eventually(t, func() bool { return len(tampered.snapshot()) == 1 && len(active.snapshot()) == 1 },
		5*time.Second, 10*time.Millisecond)
	assert.Equal(t, []bool{true}, tampered.snapshot())
	assert.Equal(t, []bool{false}, active.snapshot())
}

func TestTamperStateSentOnConnect_RestoredWhileOffline(t *testing.T) {
	pki := newTestPKI(t)
	store := newStewardStore(t)
	registerSteward(t, store, "s1", business.StewardStatusActive)
	server, reg := newServer(t, pki, fleet.NewLockdown(store, logging.NewNoopLogger()))

	first := &tamperRecorder{}
	c1 := connect(t, pki, server, reg, "s1", first)
	require.Eventually(t, func() bool { return len(first.snapshot()) == 1 }, 5*time.Second, 10*time.Millisecond)

	// The steward goes offline and is marked tampered, then restored, while away.
	require.NoError(t, c1.Stop(context.Background()))
	require.Eventually(t, func() bool { _, ok := reg.Get("s1"); return !ok }, 5*time.Second, 10*time.Millisecond)
	setStatus(t, store, "s1", business.StewardStatusTampered, business.StewardStatusActive)
	setStatus(t, store, "s1", business.StewardStatusActive, business.StewardStatusTampered)

	second := &tamperRecorder{}
	connect(t, pki, server, reg, "s1", second)
	require.Eventually(t, func() bool { return len(second.snapshot()) == 1 }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, []bool{false}, second.snapshot())
}

func TestTamperStateSentToConnectedStewardOnTransition(t *testing.T) {
	pki := newTestPKI(t)
	store := newStewardStore(t)
	registerSteward(t, store, "s1", business.StewardStatusActive)
	ld := fleet.NewLockdown(store, logging.NewNoopLogger())
	server, reg := newServer(t, pki, ld)

	rec := &tamperRecorder{}
	connect(t, pki, server, reg, "s1", rec)
	require.Eventually(t, func() bool { return len(rec.snapshot()) == 1 }, 5*time.Second, 10*time.Millisecond)

	setStatus(t, store, "s1", business.StewardStatusTampered, business.StewardStatusActive)
	require.NoError(t, ld.NotifyTransition(context.Background(), "s1"))

	require.Eventually(t, func() bool { return len(rec.snapshot()) == 2 }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, []bool{false, true}, rec.snapshot())
}

func TestNotifyTransition_NoSender(t *testing.T) {
	store := newStewardStore(t)
	registerSteward(t, store, "s1", business.StewardStatusTampered)
	require.Error(t, fleet.NewLockdown(store, logging.NewNoopLogger()).NotifyTransition(context.Background(), "s1"))
}

// A store failure must tell the steward it is locked, never unlocked.
func TestTamperStateSentOnConnect_StoreErrorCountsAsLocked(t *testing.T) {
	pki := newTestPKI(t)
	store := newStewardStore(t)
	registerSteward(t, store, "s1", business.StewardStatusActive)
	ld := fleet.NewLockdown(failingReadStore{store}, logging.NewNoopLogger())
	server, reg := newServer(t, pki, ld)

	rec := &tamperRecorder{}
	connect(t, pki, server, reg, "s1", rec)
	require.Eventually(t, func() bool { return len(rec.snapshot()) == 1 }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, []bool{true}, rec.snapshot())
}

// memoryLink is the in-process control plane of one node, with room for one steward.
type memoryLink struct {
	bus *memory.Bus
	tamperRecorder
}

func newMemoryLink(t *testing.T, ld *fleet.Lockdown) *memoryLink {
	t.Helper()
	l := &memoryLink{bus: memory.NewBus()}
	server := memory.New(memory.ModeServer)
	l.start(t, server, map[string]interface{}{"bus": l.bus})
	ld.SetSender(server)
	return l
}

// connect attaches the steward s1, which records each TamperState it receives.
func (l *memoryLink) connect(t *testing.T) *memoryLink {
	t.Helper()
	steward := memory.New(memory.ModeClient)
	steward.SetInboundHooks(l.hooks())
	l.start(t, steward, map[string]interface{}{"bus": l.bus, "steward_id": "s1"})
	return l
}

func (l *memoryLink) start(t *testing.T, p *memory.Provider, cfg map[string]interface{}) {
	t.Helper()
	require.NoError(t, p.Initialize(context.Background(), cfg))
	require.NoError(t, p.Start(context.Background()))
	t.Cleanup(func() { _ = p.Stop(context.Background()) })
}

type movableClock struct{ at time.Time }

func (c *movableClock) Now() time.Time { return c.at }

var (
	reportsLocked  = []types.HealthReason{{Component: "report_only", Code: types.ReasonCodeTamperLocked}}
	reportsRefused = []types.HealthReason{{Component: "report_only", Code: interfaces.LockedDownReason}}
)

// Only a steward that reports the lock while its status is active or registered is told
// that it is not locked.
func TestOnReport_WhoIsTold(t *testing.T) {
	for name, tc := range map[string]struct {
		status   business.StewardStatus
		reasons  []types.HealthReason
		failRead bool
		want     []bool
		wantErr  bool
	}{
		"active, reports locked":       {status: business.StewardStatusActive, reasons: reportsLocked, want: []bool{false}},
		"active, reports a refusal":    {status: business.StewardStatusActive, reasons: reportsRefused, want: []bool{false}},
		"registered, reports locked":   {status: business.StewardStatusRegistered, reasons: reportsLocked, want: []bool{false}},
		"active, reports nothing":      {status: business.StewardStatusActive},
		"active, another reason":       {status: business.StewardStatusActive, reasons: []types.HealthReason{{Component: "config", Code: "config.invalid"}}},
		"tampered, reports locked":     {status: business.StewardStatusTampered, reasons: reportsLocked},
		"revoked, reports locked":      {status: business.StewardStatusRevoked, reasons: reportsLocked},
		"deregistered, reports locked": {status: business.StewardStatusDeregistered, reasons: reportsLocked},
		"store error":                  {status: business.StewardStatusActive, reasons: reportsLocked, failRead: true, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			store := newStewardStore(t)
			registerSteward(t, store, "s1", tc.status)
			if tc.failRead {
				store = failingReadStore{store}
			}
			ld := fleet.NewLockdown(store, logging.NewNoopLogger())
			link := newMemoryLink(t, ld).connect(t)
			err := ld.OnReport(context.Background(), "s1", tc.reasons)
			assert.Equal(t, tc.wantErr, err != nil, "error: %v", err)
			assert.Equal(t, tc.want, link.snapshot())
		})
	}
}

// A steward that keeps reporting the lock is told again only after the interval of
// what it reports, also when it reported nothing in between. A report that finds it
// tampered ends the wait.
func TestOnReport_Pace(t *testing.T) {
	for name, tc := range map[string]struct {
		reasons []types.HealthReason
		repeat  time.Duration
	}{
		"locked":         {reportsLocked, fleet.ReleaseRepeatInterval},
		"refused a pull": {reportsRefused, fleet.RefusalReleaseRepeatInterval},
	} {
		t.Run(name, func(t *testing.T) {
			store := newStewardStore(t)
			registerSteward(t, store, "s1", business.StewardStatusActive)
			clock := &movableClock{at: time.Now()}
			ld := fleet.NewLockdownWithClock(store, clock)
			link := newMemoryLink(t, ld)
			report := func(want int, reasons []types.HealthReason, msg string) {
				t.Helper()
				require.NoError(t, ld.OnReport(context.Background(), "s1", reasons))
				require.Len(t, link.snapshot(), want, msg)
			}

			require.ErrorIs(t, ld.OnReport(context.Background(), "s1", tc.reasons), interfaces.ErrStewardNotConnected)
			link.connect(t)
			report(1, tc.reasons, "a failed send does not count")
			report(1, nil, "nothing to say to a steward that works")
			report(1, tc.reasons, "told already")
			clock.at = clock.at.Add(tc.repeat - time.Second)
			report(1, tc.reasons, "still inside the interval")
			clock.at = clock.at.Add(2 * time.Second)
			report(2, tc.reasons, "the interval has passed")

			setStatus(t, store, "s1", business.StewardStatusTampered, business.StewardStatusActive)
			report(2, tc.reasons, "locked")
			setStatus(t, store, "s1", business.StewardStatusActive, business.StewardStatusTampered)
			report(3, tc.reasons, "restored once more")
		})
	}
}

// A report does not end a TamperState lock that the node sent after a failed lookup,
// until a report has found the steward tampered.
func TestOnReport_LockSentAfterAFailedLookup(t *testing.T) {
	for name, send := range map[string]func(*fleet.Lockdown, context.Context, string) error{
		"on connect":        (*fleet.Lockdown).OnConnect,
		"on the alarm path": (*fleet.Lockdown).NotifyLocked,
	} {
		t.Run(name, func(t *testing.T) { checkLockAfterFailedLookup(t, send) })
	}
}

func checkLockAfterFailedLookup(t *testing.T, send func(*fleet.Lockdown, context.Context, string) error) {
	t.Helper()
	ctx := context.Background()
	store := newStewardStore(t)
	registerSteward(t, store, "s1", business.StewardStatusActive)
	flaky := &flakyReadStore{StewardStore: store, fail: true}
	ld := fleet.NewLockdown(flaky, logging.NewNoopLogger())
	link := newMemoryLink(t, ld).connect(t)
	require.NoError(t, send(ld, ctx, "s1"))
	require.Equal(t, []bool{true}, link.snapshot())

	flaky.fail = false
	require.NoError(t, ld.OnReport(ctx, "s1", reportsLocked))
	require.Equal(t, []bool{true}, link.snapshot())

	setStatus(t, store, "s1", business.StewardStatusTampered, business.StewardStatusActive)
	require.NoError(t, ld.OnReport(ctx, "s1", reportsLocked))
	setStatus(t, store, "s1", business.StewardStatusActive, business.StewardStatusTampered)
	require.NoError(t, ld.OnReport(ctx, "s1", reportsLocked))
	assert.Equal(t, []bool{true, false}, link.snapshot())
}

// A pull that was refused because the status could not be read is answered as soon as
// the status reads as active, like any other refused pull.
func TestOnReport_PullRefusedAfterAFailedLookup(t *testing.T) {
	ctx := context.Background()
	store := newStewardStore(t)
	registerSteward(t, store, "s1", business.StewardStatusActive)
	flaky := &flakyReadStore{StewardStore: store, fail: true}
	ld := fleet.NewLockdown(flaky, logging.NewNoopLogger())
	link := newMemoryLink(t, ld).connect(t)

	require.True(t, interfaces.IsLockedDown(interfaces.CheckStewardPull(ctx, ld, "s1")))
	require.Error(t, ld.OnReport(ctx, "s1", reportsRefused), "the status still cannot be read")
	require.Empty(t, link.snapshot())

	flaky.fail = false
	require.NoError(t, ld.OnReport(ctx, "s1", reportsRefused))
	assert.Equal(t, []bool{false}, link.snapshot())
}

// The pace of one reason does not hold back the other.
func TestOnReport_PaceIsPerReason(t *testing.T) {
	store := newStewardStore(t)
	registerSteward(t, store, "s1", business.StewardStatusActive)
	ld := fleet.NewLockdown(store, logging.NewNoopLogger())
	link := newMemoryLink(t, ld).connect(t)
	for range 2 {
		require.NoError(t, ld.OnReport(context.Background(), "s1", reportsLocked))
		require.NoError(t, ld.OnReport(context.Background(), "s1", reportsRefused))
	}
	assert.Equal(t, []bool{false, false}, link.snapshot())
}

// NotifyLocked sends a lock, also when the status cannot be read, or nothing.
func TestNotifyLocked(t *testing.T) {
	for name, tc := range map[string]struct {
		status   business.StewardStatus
		failRead bool
		want     []bool
	}{
		"tampered":       {status: business.StewardStatusTampered, want: []bool{true}},
		"not locked":     {status: business.StewardStatusActive},
		"cannot be read": {status: business.StewardStatusTampered, failRead: true, want: []bool{true}},
	} {
		t.Run(name, func(t *testing.T) {
			store := newStewardStore(t)
			registerSteward(t, store, "s1", tc.status)
			ld := fleet.NewLockdown(&flakyReadStore{StewardStore: store, fail: tc.failRead}, logging.NewNoopLogger())
			link := newMemoryLink(t, ld).connect(t)
			require.NoError(t, ld.NotifyLocked(context.Background(), "s1"))
			assert.Equal(t, tc.want, link.snapshot())
		})
	}
}

// A lock that is recorded and sent while a report is being answered reaches the steward
// after that answer, so the lock is the last thing it is told.
func TestLockdown_ALockIsNotFollowedByAnOlderRelease(t *testing.T) {
	for name, release := range map[string]func(*fleet.Lockdown) error{
		"report": func(ld *fleet.Lockdown) error { return ld.OnReport(context.Background(), "s1", reportsLocked) },
		"notify": func(ld *fleet.Lockdown) error { return ld.NotifyTransition(context.Background(), "s1") },
	} {
		t.Run(name, func(t *testing.T) {
			store := newStewardStore(t)
			registerSteward(t, store, "s1", business.StewardStatusActive)
			held := &heldReadStore{StewardStore: store, read: make(chan struct{}), resume: make(chan struct{})}
			ld := fleet.NewLockdown(held, logging.NewNoopLogger())
			link := newMemoryLink(t, ld).connect(t)

			released, locked := make(chan error, 1), make(chan error, 1)
			go func() { released <- release(ld) }()
			<-held.read
			setStatus(t, store, "s1", business.StewardStatusTampered, business.StewardStatusActive)
			go func() { locked <- ld.NotifyLocked(context.Background(), "s1") }()
			assert.Never(t, func() bool { return len(link.snapshot()) > 0 }, 200*time.Millisecond, 5*time.Millisecond,
				"nothing is sent between the read and the send of the release")
			close(held.resume)

			require.NoError(t, <-released)
			require.NoError(t, <-locked)
			assert.Equal(t, []bool{false, true}, link.snapshot())
		})
	}
}

// heldReadStore is a real StewardStore whose first read, once done, is held until resume
// is closed.
type heldReadStore struct {
	business.StewardStore
	once         sync.Once
	read, resume chan struct{}
}

func (s *heldReadStore) GetSteward(ctx context.Context, id string) (*business.StewardRecord, error) {
	record, err := s.StewardStore.GetSteward(ctx, id)
	first := false
	s.once.Do(func() { first = true })
	if first {
		close(s.read)
		<-s.resume
	}
	return record, err
}

// flakyReadStore is a real StewardStore whose reads fail while fail is set.
type flakyReadStore struct {
	business.StewardStore
	fail bool
}

func (s *flakyReadStore) GetSteward(ctx context.Context, id string) (*business.StewardRecord, error) {
	if s.fail {
		return nil, errors.New("store unavailable")
	}
	return s.StewardStore.GetSteward(ctx, id)
}

func TestOnReport_NoSender(t *testing.T) {
	store := newStewardStore(t)
	registerSteward(t, store, "s1", business.StewardStatusActive)
	require.Error(t, fleet.NewLockdown(store, logging.NewNoopLogger()).OnReport(context.Background(), "s1", reportsLocked))
}
