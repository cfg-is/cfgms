// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/api"
	controllerconfig "github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/tenant"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/storage/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
	pkgtesting "github.com/cfgis/cfgms/pkg/testing"
	pkgtestutil "github.com/cfgis/cfgms/pkg/testutil"
)

const (
	gateTestSteward = "steward-gate"
	gateTestCaller  = "root-op"
	gateTestCommand = "push-1-steward-gate"
)

// flakyCrossingStore is a real crossing store whose lookup fails while broken is set.
type flakyCrossingStore struct {
	business.TenantCrossingStore
	broken bool
}

func (f *flakyCrossingStore) HasActiveTenantCrossing(ctx context.Context, principalID, tenantID string) (bool, error) {
	if f.broken {
		return false, errors.New("forced crossing lookup failure")
	}
	return f.TenantCrossingStore.HasActiveTenantCrossing(ctx, principalID, tenantID)
}

// pushGateFixture is a drain hook gated by a real API server, over real stores that
// hold one steward of client-1 (root > msp-a > client-1) with one pending delivery.
type pushGateFixture struct {
	stores    *interfaces.StorageManager
	crossings *flakyCrossingStore
	server    *api.Server
	hook      *service.PendingDeliveryDrainHook
	logger    *recordingLogger
	received  chan *controlplaneTypes.SignedCommand
}

func newPushGateFixture(t *testing.T, payload map[string]interface{}) *pushGateFixture {
	t.Helper()
	ctx := context.Background()
	pkgtestutil.SetupSecretsEnvForTest(t)

	stores := pkgtesting.SetupTestStorage(t)
	tenants := tenant.NewManager(tenant.NewStorageAdapter(stores.GetTenantStore()), nil)
	for _, req := range []*tenant.TenantRequest{
		{ID: "root"}, {ID: "msp-a", ParentID: "root"}, {ID: "client-1", ParentID: "msp-a"},
	} {
		_, err := tenants.CreateTenant(ctx, req)
		require.NoError(t, err)
	}

	cfg := controllerconfig.DefaultConfig()
	cfg.Certificate.EnableCertManagement = false
	server, err := api.New(cfg, logging.NewNoopLogger(), nil, nil, nil, nil, nil, tenants, nil,
		nil, nil, nil, "", nil, nil, nil, stores.GetPushStore(), nil, nil, nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Close(closeCtx)
	})
	crossings := &flakyCrossingStore{TenantCrossingStore: stores.GetTenantCrossingStore()}
	server.SetTenantCrossingStore(crossings)

	require.NoError(t, stores.GetStewardStore().RegisterSteward(ctx, &business.StewardRecord{
		ID: gateTestSteward, TenantID: "client-1", Status: business.StewardStatusActive,
	}))
	require.NoError(t, stores.GetCommandStore().CreateCommandRecord(ctx, &business.CommandRecord{
		ID: gateTestCommand, Type: string(controlplaneTypes.CommandSyncConfig), StewardID: gateTestSteward,
		TenantID: "client-1", Payload: payload, DeliveryStatus: business.DeliveryStatusPending,
	}))

	publisher, received := newDrainHookTestPublisher(t, gateTestSteward)
	logger := &recordingLogger{}
	hook := service.NewPendingDeliveryDrainHook(stores.GetCommandStore(), stores.GetStewardStore(), publisher, logger)
	return &pushGateFixture{stores: stores, crossings: crossings, server: server, hook: hook, logger: logger, received: received}
}

func gatePushPayload() map[string]interface{} {
	return map[string]interface{}{"push_id": "push-1", "config_id": "cfg-1", "version": "1.0.0"}
}

func (f *pushGateFixture) storePush(t *testing.T, boundary business.PushCrossingBoundary) {
	t.Helper()
	require.NoError(t, f.stores.GetPushStore().CreatePush(context.Background(), &business.PushRecord{
		ID: "push-1", ConfigID: "cfg-1", TenantID: "client-1", Version: "1.0.0",
		Status: business.PushStatusCompleted, InitiatedBy: gateTestCaller, Data: []byte(`{}`),
		CrossingBoundary: boundary,
	}))
}

func (f *pushGateFixture) grantOnMSP(t *testing.T) {
	t.Helper()
	now := time.Now().UTC()
	require.NoError(t, f.crossings.CreateTenantCrossing(context.Background(), &business.TenantCrossing{
		ID: "grant-1", TenantID: "msp-a", Kind: business.TenantCrossingKindGrant, GrantedBy: "msp-a-admin",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
}

func (f *pushGateFixture) connect(t *testing.T) {
	t.Helper()
	require.NoError(t, f.hook.OnConnect(context.Background(), gateTestSteward))
}

func (f *pushGateFixture) requireSent(t *testing.T) {
	t.Helper()
	select {
	case cmd := <-f.received:
		assert.Equal(t, gateTestCommand, cmd.Command.ID)
	case <-time.After(2 * time.Second):
		t.Fatal("the steward never received the pending command")
	}
	f.requireRow(t, business.DeliveryStatusDelivered, "")
}

func (f *pushGateFixture) requireRow(t *testing.T, status business.DeliveryStatus, detail string) {
	t.Helper()
	rec, err := f.stores.GetCommandStore().GetCommandRecord(context.Background(), gateTestCommand)
	require.NoError(t, err)
	assert.Equal(t, status, rec.DeliveryStatus)
	assert.Equal(t, detail, rec.DeliveryDetail)
}

// The crossing that admitted the push ended before the steward reconnected, and the
// steward did not move: the row ends with the code, nothing is sent, and a crossing
// given later does not release it.
func TestPushDeliveryGate_CrossingEndedBeforeReconnectRejectsTheRow(t *testing.T) {
	f := newPushGateFixture(t, gatePushPayload())
	f.hook.SetPushDeliveryGate(f.server)
	f.storePush(t, business.PushCrossingBoundarySubject)
	f.grantOnMSP(t)
	require.NoError(t, f.crossings.RevokeTenantCrossing(context.Background(), "grant-1"))

	f.connect(t)
	requireNothingReceived(t, f.received)
	f.requireRow(t, business.DeliveryStatusRejected, "push_crossing_not_active")

	now := time.Now().UTC()
	require.NoError(t, f.crossings.CreateTenantCrossing(context.Background(), &business.TenantCrossing{
		ID: "grant-2", TenantID: "msp-a", Kind: business.TenantCrossingKindGrant, GrantedBy: "msp-a-admin",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}))
	f.connect(t)
	requireNothingReceived(t, f.received)
	f.requireRow(t, business.DeliveryStatusRejected, "push_crossing_not_active")
}

func TestPushDeliveryGate_AllowedPushIsSent(t *testing.T) {
	t.Run("active crossing on the MSP", func(t *testing.T) {
		f := newPushGateFixture(t, gatePushPayload())
		f.hook.SetPushDeliveryGate(f.server)
		f.storePush(t, business.PushCrossingBoundarySubject)
		f.grantOnMSP(t)
		f.connect(t)
		f.requireSent(t)
	})
	t.Run("tenant caller's push with no crossing", func(t *testing.T) {
		f := newPushGateFixture(t, gatePushPayload())
		f.hook.SetPushDeliveryGate(f.server)
		f.storePush(t, business.PushCrossingBoundaryExempt)
		f.connect(t)
		f.requireSent(t)
	})
}

// A push whose record is missing or does not state its origin ends with its own code,
// even while a crossing is active.
func TestPushDeliveryGate_UnknownOriginRejectsTheRow(t *testing.T) {
	for _, withRecord := range []bool{true, false} {
		name := "record without the state"
		if !withRecord {
			name = "no record"
		}
		t.Run(name, func(t *testing.T) {
			f := newPushGateFixture(t, gatePushPayload())
			f.hook.SetPushDeliveryGate(f.server)
			f.grantOnMSP(t)
			if withRecord {
				f.storePush(t, business.PushCrossingBoundaryUnknown)
			}
			f.connect(t)
			requireNothingReceived(t, f.received)
			f.requireRow(t, business.DeliveryStatusRejected, "push_origin_unknown_push_again")
		})
	}
}

// A lookup that fails is not a refusal: the row stays pending, and a later connect
// without the fault sends it.
func TestPushDeliveryGate_LookupErrorLeavesTheRowPending(t *testing.T) {
	f := newPushGateFixture(t, gatePushPayload())
	f.hook.SetPushDeliveryGate(f.server)
	f.storePush(t, business.PushCrossingBoundarySubject)
	f.grantOnMSP(t)

	f.crossings.broken = true
	f.connect(t)
	requireNothingReceived(t, f.received)
	f.requireRow(t, business.DeliveryStatusPending, "")
	assert.Contains(t, f.logger.allText(), "leaving pending")

	f.crossings.broken = false
	f.connect(t)
	f.requireSent(t)
}

func TestPushDeliveryGate_NoGateLeavesTheRowPending(t *testing.T) {
	f := newPushGateFixture(t, gatePushPayload())
	f.storePush(t, business.PushCrossingBoundaryExempt)

	f.connect(t)
	requireNothingReceived(t, f.received)
	f.requireRow(t, business.DeliveryStatusPending, "")

	f.hook.SetPushDeliveryGate(f.server)
	f.connect(t)
	f.requireSent(t)
}

// Rows that deliver no config push never ask the gate: they are sent with none wired.
func TestPushDeliveryGate_OtherRowsAreNotGated(t *testing.T) {
	t.Run("sync_config row without a push_id", func(t *testing.T) {
		f := newPushGateFixture(t, map[string]interface{}{"version": "1.0.0"})
		f.connect(t)
		f.requireSent(t)
	})
	t.Run("another command type", func(t *testing.T) {
		f := newPushGateFixture(t, gatePushPayload())
		ctx := context.Background()
		// Only the other row is left to drain; its payload names a push all the same.
		require.NoError(t, f.stores.GetCommandStore().UpdateDeliveryStatus(ctx, gateTestCommand, business.DeliveryStatusDelivered, ""))
		require.NoError(t, f.stores.GetCommandStore().CreateCommandRecord(ctx, &business.CommandRecord{
			ID: "cmd-dna", Type: string(controlplaneTypes.CommandSyncDNA), StewardID: gateTestSteward,
			TenantID: "client-1", Payload: gatePushPayload(), DeliveryStatus: business.DeliveryStatusPending,
		}))
		f.connect(t)
		select {
		case cmd := <-f.received:
			assert.Equal(t, "cmd-dna", cmd.Command.ID)
		case <-time.After(2 * time.Second):
			t.Fatal("a row of another command type must be sent with no gate wired")
		}
	})
}

// The gate is asked about the steward's current tenant, not the tenant the row is
// labelled with. The child tenant's ID is artificial: the store matches a row to a
// steward below its label by path prefix, so only an ID with a "/" lets a row labelled
// root reach the gate.
func TestPushDeliveryGate_JudgesTheStewardsTenantNotTheRowsLabel(t *testing.T) {
	const stewardID, commandID, childTenant = "steward-child", "push-1-steward-child", "root/client-2"
	f := newPushGateFixture(t, gatePushPayload())
	f.hook.SetPushDeliveryGate(f.server)
	f.storePush(t, business.PushCrossingBoundarySubject)
	ctx := context.Background()
	now := time.Now().UTC()
	require.NoError(t, f.stores.GetTenantStore().CreateTenant(ctx, &business.TenantData{
		ID: childTenant, Name: childTenant, ParentID: "root", Status: business.TenantStatusActive, CreatedAt: now, UpdatedAt: now,
	}))
	require.NoError(t, f.stores.GetStewardStore().RegisterSteward(ctx, &business.StewardRecord{
		ID: stewardID, TenantID: childTenant, Status: business.StewardStatusActive,
	}))
	require.NoError(t, f.stores.GetCommandStore().CreateCommandRecord(ctx, &business.CommandRecord{
		ID: commandID, Type: string(controlplaneTypes.CommandSyncConfig), StewardID: stewardID,
		TenantID: "root", Payload: gatePushPayload(), DeliveryStatus: business.DeliveryStatusPending,
	}))

	require.NoError(t, f.hook.OnConnect(ctx, stewardID))

	rec, err := f.stores.GetCommandStore().GetCommandRecord(ctx, commandID)
	require.NoError(t, err)
	assert.Equal(t, business.DeliveryStatusRejected, rec.DeliveryStatus)
	assert.Equal(t, business.DeliveryDetailPushCrossingNotActive, rec.DeliveryDetail)
}

// failingStatusStore is a real command store whose delivery-status write fails.
type failingStatusStore struct{ business.CommandStore }

func (failingStatusStore) UpdateDeliveryStatus(context.Context, string, business.DeliveryStatus, string) error {
	return errors.New("forced status write failure")
}

// A refusal that cannot be recorded still sends nothing: the row stays pending and the
// next connect decides again.
func TestPushDeliveryGate_UnrecordedRefusalSendsNothing(t *testing.T) {
	f := newPushGateFixture(t, gatePushPayload())
	f.storePush(t, business.PushCrossingBoundarySubject)
	publisher, received := newDrainHookTestPublisher(t, gateTestSteward)
	hook := service.NewPendingDeliveryDrainHook(failingStatusStore{f.stores.GetCommandStore()}, f.stores.GetStewardStore(), publisher, f.logger)
	hook.SetPushDeliveryGate(f.server)

	require.NoError(t, hook.OnConnect(context.Background(), gateTestSteward))
	requireNothingReceived(t, received)
	f.requireRow(t, business.DeliveryStatusPending, "")
	assert.Contains(t, f.logger.allText(), "failed to record refused config push")
}
