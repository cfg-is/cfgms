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

	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/features/tenant"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// newAncestorFixture is a pushGateFixture whose own row is settled, so that only the
// rows a test adds are left to drain. The steward lives in client-1, a child of msp-a;
// client-2 is another child of msp-a, msp-b a separate MSP and site-1 a child of client-1.
func newAncestorFixture(t *testing.T) *pushGateFixture {
	t.Helper()
	f := newPushGateFixture(t, gatePushPayload())
	f.hook.SetPushDeliveryGate(f.server)
	createTestTenants(t, tenant.NewManager(f.stores.GetTenantStore(), nil),
		&tenant.TenantRequest{ID: "client-2", ParentID: "msp-a"},
		&tenant.TenantRequest{ID: "msp-b", ParentID: "root"},
		&tenant.TenantRequest{ID: "site-1", ParentID: "client-1"})
	require.NoError(t, f.stores.GetCommandStore().UpdateDeliveryStatus(context.Background(), gateTestCommand, business.DeliveryStatusDelivered, ""))
	return f
}

// addRow stores a pending row for the steward labelled with tenantID; its ID is
// "row-" and the label.
func (f *pushGateFixture) addRow(t *testing.T, tenantID string, payload map[string]interface{}) {
	t.Helper()
	require.NoError(t, f.stores.GetCommandStore().CreateCommandRecord(context.Background(), &business.CommandRecord{
		ID: "row-" + tenantID, Type: string(controlplaneTypes.CommandSyncConfig), StewardID: gateTestSteward,
		TenantID: tenantID, Payload: payload, DeliveryStatus: business.DeliveryStatusPending,
	}))
}

func (f *pushGateFixture) requireRowOf(t *testing.T, tenantID string, status business.DeliveryStatus, detail string) {
	t.Helper()
	rec, err := f.stores.GetCommandStore().GetCommandRecord(context.Background(), "row-"+tenantID)
	require.NoError(t, err)
	assert.Equal(t, status, rec.DeliveryStatus, tenantID)
	assert.Equal(t, detail, rec.DeliveryDetail, tenantID)
}

// requireReceived takes one command per wanted row ID, in any order, and then none.
func (f *pushGateFixture) requireReceived(t *testing.T, want ...string) {
	t.Helper()
	got := make([]string, 0, len(want))
	for range want {
		select {
		case cmd := <-f.received:
			got = append(got, service.DeliveryRowID(cmd.Command.ID))
		case <-time.After(2 * time.Second):
			t.Fatalf("the steward received %v, want %v", got, want)
		}
	}
	assert.ElementsMatch(t, want, got)
	requireNothingReceived(t, f.received)
}

// An MSP pushed to a client tenant's steward that was offline: the row carries the
// MSP's tenant and is sent when the steward connects.
func TestPendingDeliveryDrainHook_AncestorLabelledPushIsSentOnConnect(t *testing.T) {
	t.Run("push of an MSP caller", func(t *testing.T) {
		f := newAncestorFixture(t)
		f.storePush(t, business.PushCrossingBoundaryExempt)
		f.addRow(t, "msp-a", gatePushPayload())

		f.connect(t)
		f.requireReceived(t, "row-msp-a")
		f.requireRowOf(t, "msp-a", business.DeliveryStatusPending, business.DeliveryDetailSentAwaitingSteward)
	})
	t.Run("push of a root caller with an active crossing", func(t *testing.T) {
		f := newAncestorFixture(t)
		f.storePush(t, business.PushCrossingBoundarySubject)
		f.grantOnMSP(t)
		f.addRow(t, "root", gatePushPayload())

		f.connect(t)
		f.requireReceived(t, "row-root")
		f.requireRowOf(t, "root", business.DeliveryStatusPending, business.DeliveryDetailSentAwaitingSteward)
	})
}

func TestPendingDeliveryDrainHook_AncestorLabelledPushStaysBehindTheGate(t *testing.T) {
	t.Run("refused", func(t *testing.T) {
		f := newAncestorFixture(t)
		f.storePush(t, business.PushCrossingBoundarySubject)
		f.addRow(t, "msp-a", gatePushPayload())

		f.connect(t)
		requireNothingReceived(t, f.received)
		f.requireRowOf(t, "msp-a", business.DeliveryStatusRejected, business.DeliveryDetailPushCrossingNotActive)
	})
	t.Run("undecided", func(t *testing.T) {
		f := newAncestorFixture(t)
		f.storePush(t, business.PushCrossingBoundarySubject)
		f.grantOnMSP(t)
		f.addRow(t, "msp-a", gatePushPayload())

		f.crossings.broken = true
		f.connect(t)
		requireNothingReceived(t, f.received)
		f.requireRowOf(t, "msp-a", business.DeliveryStatusPending, "")
		assert.Contains(t, f.logger.allText(), "could not decide whether a config push may be sent")

		f.crossings.broken = false
		f.connect(t)
		f.requireReceived(t, "row-msp-a")
	})
}

// A delivery reaches only stewards inside the subtree of the tenant it is labelled
// with. The gate allows every row here, so the label alone decides.
func TestPendingDeliveryDrainHook_SendsOnlyOwnAndAncestorLabels(t *testing.T) {
	f := newAncestorFixture(t)
	f.storePush(t, business.PushCrossingBoundaryExempt)
	outside := []string{"msp-b", "client-2", "site-1"}
	for _, tenantID := range append([]string{"client-1", "msp-a"}, outside...) {
		f.addRow(t, tenantID, gatePushPayload())
	}

	f.connect(t)
	f.requireReceived(t, "row-client-1", "row-msp-a")
	for _, tenantID := range outside {
		f.requireRowOf(t, tenantID, business.DeliveryStatusPending, "")
	}
}

// A row that delivers no config push is labelled with the tenant the steward had when
// it was written. After a move into a child tenant that label is an ancestor's, and
// the gate judges config pushes only, so the row is not sent.
func TestPendingDeliveryDrainHook_AncestorLabelledRowOfNoPushIsNotSent(t *testing.T) {
	f := newAncestorFixture(t)
	f.addRow(t, "msp-a", nil)
	f.addRow(t, "client-1", nil)

	f.connect(t)
	f.requireReceived(t, "row-client-1")
	f.requireRowOf(t, "msp-a", business.DeliveryStatusPending, "")
}

var errHierarchyLookup = errors.New("forced hierarchy lookup failure")

// brokenHierarchy is a real tenant store whose hierarchy lookup fails.
type brokenHierarchy struct{ business.TenantStore }

func (brokenHierarchy) GetTenantPath(context.Context, string) ([]string, error) {
	return nil, errHierarchyLookup
}

// listCounter is a real command store that counts the pending-delivery reads.
type listCounter struct {
	business.CommandStore
	lists int
}

func (l *listCounter) ListPendingDeliveries(ctx context.Context, stewardID string, tenantChain []string) ([]*business.CommandRecord, error) {
	l.lists++
	return l.CommandStore.ListPendingDeliveries(ctx, stewardID, tenantChain)
}

// Without the ancestors nothing is listed and nothing is sent, not even the rows of
// the steward's own tenant. A later connect that can read them sends every row.
func TestPendingDeliveryDrainHook_FailedHierarchyLookupSendsNothing(t *testing.T) {
	f := newAncestorFixture(t)
	f.storePush(t, business.PushCrossingBoundaryExempt)
	f.addRow(t, "client-1", gatePushPayload())
	f.addRow(t, "msp-a", gatePushPayload())
	publisher, received := newDrainHookTestPublisher(t, gateTestSteward)

	for name, tenants := range map[string]tenant.TenantPathGetter{
		"lookup error": brokenHierarchy{f.stores.GetTenantStore()},
		"no source":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			store := &listCounter{CommandStore: f.stores.GetCommandStore()}
			hook := service.NewPendingDeliveryDrainHook(store, f.stores.GetStewardStore(), tenants, publisher, f.logger)
			hook.SetPushDeliveryGate(f.server)

			err := hook.OnConnect(context.Background(), gateTestSteward)
			require.Error(t, err)
			if tenants != nil {
				require.ErrorIs(t, err, errHierarchyLookup)
			}
			assert.Zero(t, store.lists, "nothing may be listed without the tenant chain")
			requireNothingReceived(t, received)
			f.requireRowOf(t, "client-1", business.DeliveryStatusPending, "")
			f.requireRowOf(t, "msp-a", business.DeliveryStatusPending, "")
		})
	}

	f.connect(t)
	f.requireReceived(t, "row-client-1", "row-msp-a")
}
