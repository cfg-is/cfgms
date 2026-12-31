// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package agentremoval_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/agentremoval"
	"github.com/cfgis/cfgms/features/controller/commands"
	cpInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	"github.com/cfgis/cfgms/pkg/controlplane/providers/memory"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	"github.com/cfgis/cfgms/pkg/transport/registry"
)

const stewardID = "steward-1"

// sent is one command the publisher handed to the control plane.
type sent struct {
	command cpTypes.Command
	origin  string
}

// recordingPlane is a real memory control plane that notes what it is asked to
// send, and can fail a send with a given error.
type recordingPlane struct {
	cpInterfaces.ControlPlaneProvider

	mu   sync.Mutex
	sent []sent
	fail error
}

func (p *recordingPlane) SendCommand(ctx context.Context, signed *cpTypes.SignedCommand) error {
	origin, _ := commands.OperatorOrigin(ctx)
	p.mu.Lock()
	p.sent = append(p.sent, sent{command: signed.Command, origin: origin})
	fail := p.fail
	p.mu.Unlock()
	if fail != nil {
		return fail
	}
	return p.ControlPlaneProvider.SendCommand(ctx, signed)
}

func (p *recordingPlane) all() []sent {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]sent(nil), p.sent...)
}

func (p *recordingPlane) failWith(err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fail = err
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type fixture struct {
	t         *testing.T
	store     business.StewardStore
	bus       *memory.Bus
	plane     *recordingPlane
	publisher *commands.Publisher
	registry  registry.Registry
	clock     *clock
	service   *agentremoval.Service

	mu      sync.Mutex
	audited []business.StewardRemovalState
	actors  []agentremoval.Actor
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	f := &fixture{t: t, store: newStewardStore(t), bus: memory.NewBus(), registry: registry.NewRegistry(),
		clock: &clock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}}
	server := memory.New(memory.ModeServer)
	require.NoError(t, server.Initialize(ctx, map[string]interface{}{"bus": f.bus}))
	require.NoError(t, server.Start(ctx))
	t.Cleanup(func() { _ = server.Stop(context.Background()) })
	f.plane = &recordingPlane{ControlPlaneProvider: server}

	var err error
	f.publisher, err = commands.New(&commands.Config{ControlPlane: f.plane, Logger: logging.NewNoopLogger()})
	require.NoError(t, err)
	require.NoError(t, f.store.RegisterSteward(ctx, &business.StewardRecord{
		ID: stewardID, TenantID: "tenant-a", Status: business.StewardStatusActive,
	}))
	f.service = f.newService(f.publisher)
	return f
}

// newService is one controller node's service over the shared store.
func (f *fixture) newService(publisher agentremoval.Publisher) *agentremoval.Service {
	return &agentremoval.Service{
		Store:     f.store,
		Publisher: publisher,
		Features:  commands.NewCapabilityResolver(f.registry, f.store, logging.NewNoopLogger()),
		Record: func(_ context.Context, _ *business.StewardRecord, removal *business.StewardRemoval, actor agentremoval.Actor) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.audited = append(f.audited, removal.State)
			f.actors = append(f.actors, actor)
		},
		Logger: logging.NewNoopLogger(),
		Now:    f.clock.Now,
	}
}

func (f *fixture) states() []business.StewardRemovalState {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]business.StewardRemovalState(nil), f.audited...)
}

type nopSender struct{}

func (nopSender) SendMsg(interface{}) error { return nil }

// connect attaches the steward to the control plane, with a connection on this
// node that declared the given features.
func (f *fixture) connect(features ...string) *memory.Provider {
	f.t.Helper()
	client := f.attach()
	f.declare(features...)
	return client
}

func (f *fixture) attach() *memory.Provider {
	f.t.Helper()
	ctx := context.Background()
	client := memory.New(memory.ModeClient)
	require.NoError(f.t, client.Initialize(ctx, map[string]interface{}{"bus": f.bus, "steward_id": stewardID}))
	require.NoError(f.t, client.Start(ctx))
	f.t.Cleanup(func() { _ = client.Stop(context.Background()) })
	return client
}

func (f *fixture) declare(features ...string) {
	f.t.Helper()
	f.registry.Unregister(stewardID)
	conn := &registry.StewardConnection{StewardID: stewardID, Sender: nopSender{}, ConnectionID: "conn-1", ConnectedAt: time.Now()}
	require.NoError(f.t, f.registry.Register(conn))
	conn.SettleDeclaredCapabilities(nil, nil, features)
}

// ready connects a steward that can remove itself.
func (f *fixture) ready() *memory.Provider {
	f.t.Helper()
	return f.connect(cpTypes.FeatureRemoteRemoval)
}

func (f *fixture) record() *business.StewardRecord {
	f.t.Helper()
	record, err := f.store.GetSteward(context.Background(), stewardID)
	require.NoError(f.t, err)
	return record
}

func (f *fixture) removal() *business.StewardRemoval {
	f.t.Helper()
	return f.record().Removal
}

func (f *fixture) status(status business.StewardStatus) {
	f.t.Helper()
	require.NoError(f.t, f.store.UpdateStewardStatus(context.Background(), stewardID, status))
}

func (f *fixture) request(sig agentremoval.Signature) *business.StewardRemoval {
	f.t.Helper()
	if sig.Principal == "" {
		sig.Principal = "alice"
	}
	removal, err := f.service.Request(context.Background(), f.record(), sig)
	require.NoError(f.t, err)
	return removal
}

func (f *fixture) deliver() {
	f.t.Helper()
	require.NoError(f.t, f.service.Deliver(context.Background(), stewardID))
}

func (f *fixture) event(event *cpTypes.Event) {
	f.t.Helper()
	require.NoError(f.t, f.service.HandleEvent(context.Background(), event))
}

// currentRevision is the revision part of a command ID no send is newer than.
const currentRevision = ".99"

// result is the completion event a steward sends for steward.remove.
func result(removalID, code, reason string) *cpTypes.Event {
	return &cpTypes.Event{Type: cpTypes.EventScriptCompleted, StewardID: stewardID, CommandID: removalID + currentRevision,
		Details: map[string]interface{}{"execution_id": removalID, "verb": "steward.remove", "result_code": code, "reason": reason}}
}

// refusal is the event of a command the steward's handler refused.
func refusal(removalID, message string) *cpTypes.Event {
	return &cpTypes.Event{Type: cpTypes.EventCommandFailed, StewardID: stewardID, CommandID: removalID + currentRevision,
		Details: map[string]interface{}{"error": message}}
}

func proof() agentremoval.Signature {
	return agentremoval.Signature{Principal: "bob", Params: map[string]interface{}{
		"nonce": "n-1", "targets": []string{stewardID}, "verb": "other",
	}}
}
