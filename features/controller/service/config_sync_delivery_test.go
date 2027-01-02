// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package service_test

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/commands"
	"github.com/cfgis/cfgms/features/controller/service"
	stewardcommands "github.com/cfgis/cfgms/features/steward/commands"
	cpinterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

const syncSteward = "steward-sync"

func TestRepeatCommandID_RoundTrip(t *testing.T) {
	for _, row := range []string{"cfg-update-steward-1-5f0c", "a~b", "row~", "~", "row~0123456", "row~DEADBEEF", "row~0123456g"} {
		assert.Equal(t, row, service.DeliveryRowID(row), "an ID without a repeat suffix is the row ID")
		repeat := service.RepeatCommandID(row)
		assert.Regexp(t, "^"+regexp.QuoteMeta(row)+"~[0-9a-f]{8}$", repeat)
		assert.Equal(t, row, service.DeliveryRowID(repeat))
		assert.NotEqual(t, repeat, service.RepeatCommandID(row), "each repeat has its own ID")
	}
	assert.Empty(t, service.DeliveryRowID(""))
}

func createTypedRecord(t *testing.T, store business.CommandStore, id string, cmdType controlplaneTypes.CommandType, status business.DeliveryStatus) {
	t.Helper()
	createRecordOfType(t, store, id, syncSteward, cmdType, status)
}

func requireDelivery(t *testing.T, store business.CommandStore, id string, status business.DeliveryStatus, detail string) {
	t.Helper()
	rec, err := store.GetCommandRecord(context.Background(), id)
	require.NoError(t, err)
	assert.Equal(t, status, rec.DeliveryStatus, id)
	assert.Equal(t, detail, rec.DeliveryDetail, id)
}

func syncReport(commandID, stewardID string, typ controlplaneTypes.EventType) *controlplaneTypes.Event {
	return &controlplaneTypes.Event{
		ID: "evt", Type: typ, StewardID: stewardID, CommandID: commandID, Timestamp: time.Now(),
		Details: map[string]interface{}{"error": "steward supplied text"},
	}
}

func TestConfirmConfigSync(t *testing.T) {
	const (
		completed = controlplaneTypes.EventCommandCompleted
		failed    = controlplaneTypes.EventCommandFailed
		syncType  = controlplaneTypes.CommandSyncConfig
	)
	tests := []struct {
		name       string
		cmdType    controlplaneTypes.CommandType
		from       business.DeliveryStatus
		event      *controlplaneTypes.Event
		wantStatus business.DeliveryStatus
		wantDetail string
	}{
		{"completed", syncType, business.DeliveryStatusPending, syncReport("row", syncSteward, completed), business.DeliveryStatusAcknowledged, ""},
		{"completed for a repeat", syncType, business.DeliveryStatusPending, syncReport(service.RepeatCommandID("row"), syncSteward, completed), business.DeliveryStatusAcknowledged, ""},
		{"completed for a row an older controller marked delivered", syncType, business.DeliveryStatusDelivered, syncReport("row", syncSteward, completed), business.DeliveryStatusAcknowledged, ""},
		{"failed", syncType, business.DeliveryStatusPending, syncReport("row", syncSteward, failed), business.DeliveryStatusPending, "steward_reported_failure"},
		{"failed leaves a row an older controller marked delivered", syncType, business.DeliveryStatusDelivered, syncReport("row", syncSteward, failed), business.DeliveryStatusDelivered, ""},
		{"completed under a suffixed ID of another command type", controlplaneTypes.CommandExecuteScript, business.DeliveryStatusDelivered, syncReport(service.RepeatCommandID("row"), syncSteward, completed), business.DeliveryStatusDelivered, ""},
		{"received settles nothing", syncType, business.DeliveryStatusPending, syncReport("row", syncSteward, controlplaneTypes.EventCommandReceived), business.DeliveryStatusPending, ""},
		{"foreign steward", syncType, business.DeliveryStatusPending, syncReport("row", "steward-other", completed), business.DeliveryStatusPending, ""},
		{"foreign steward failed", syncType, business.DeliveryStatusPending, syncReport("row", "steward-other", failed), business.DeliveryStatusPending, ""},
		{"another command type", controlplaneTypes.CommandExecuteScript, business.DeliveryStatusDelivered, syncReport("row", syncSteward, completed), business.DeliveryStatusDelivered, ""},
		{"late completed after rejected", syncType, business.DeliveryStatusRejected, syncReport("row", syncSteward, completed), business.DeliveryStatusRejected, ""},
		{"late failed after acknowledged", syncType, business.DeliveryStatusAcknowledged, syncReport("row", syncSteward, failed), business.DeliveryStatusAcknowledged, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := newRecorderCommandStore(t)
			createTypedRecord(t, store, "row", tt.cmdType, tt.from)
			service.ConfirmConfigSync(context.Background(), store, logging.NewNoopLogger(), tt.event)
			requireDelivery(t, store, "row", tt.wantStatus, tt.wantDetail)
		})
	}

	t.Run("a foreign steward's report is logged", func(t *testing.T) {
		store := newRecorderCommandStore(t)
		createTypedRecord(t, store, "row", syncType, business.DeliveryStatusPending)
		logger := logging.NewCapturingLogger()
		service.ConfirmConfigSync(context.Background(), store, logger, syncReport("row", "steward-other\nforged", completed))
		entry, ok := logger.FindWarn("Dropping config sync report from a steward that does not own the record")
		require.True(t, ok)
		assert.NotContains(t, entry["event_steward_id"], "\n")
	})
	t.Run("nothing to settle", func(t *testing.T) {
		logger := logging.NewCapturingLogger()
		store := newRecorderCommandStore(t)
		service.ConfirmConfigSync(context.Background(), nil, logger, syncReport("row", syncSteward, completed))
		service.ConfirmConfigSync(context.Background(), store, logger, nil)
		service.ConfirmConfigSync(context.Background(), store, logger, syncReport("", syncSteward, completed))
		service.ConfirmConfigSync(context.Background(), store, logger, syncReport("no-row", syncSteward, completed))
		_, err := store.GetCommandRecord(context.Background(), "no-row")
		assert.ErrorIs(t, err, business.ErrCommandNotFound)
	})
	t.Run("a store fault is logged and changes nothing", func(t *testing.T) {
		store := newRecorderCommandStore(t)
		createTypedRecord(t, store, "row", syncType, business.DeliveryStatusPending)
		logger := logging.NewCapturingLogger()
		service.ConfirmConfigSync(context.Background(), failingStatusStore{store}, logger, syncReport("row", syncSteward, completed))
		_, ok := logger.FindWarn("Failed to record the steward's config sync report")
		assert.True(t, ok)
		requireDelivery(t, store, "row", business.DeliveryStatusPending, "")
	})
}

func TestMarkSent(t *testing.T) {
	ctx := context.Background()
	get := func(t *testing.T, store business.CommandStore) *business.CommandRecord {
		t.Helper()
		rec, err := store.GetCommandRecord(ctx, "row")
		require.NoError(t, err)
		return rec
	}

	t.Run("a sync_config waits for the steward", func(t *testing.T) {
		store := newRecorderCommandStore(t)
		createTypedRecord(t, store, "row", controlplaneTypes.CommandSyncConfig, business.DeliveryStatusPending)
		rec := get(t, store)
		status, err := service.MarkSent(ctx, store, rec)
		require.NoError(t, err)
		assert.Equal(t, business.DeliveryStatusPending, status)
		assert.Equal(t, "sent_awaiting_steward", rec.DeliveryDetail)
		requireDelivery(t, store, "row", business.DeliveryStatusPending, "sent_awaiting_steward")
	})
	t.Run("another type is delivered", func(t *testing.T) {
		store := newRecorderCommandStore(t)
		createTypedRecord(t, store, "row", controlplaneTypes.CommandExecuteScript, business.DeliveryStatusPending)
		status, err := service.MarkSent(ctx, store, get(t, store))
		require.NoError(t, err)
		assert.Equal(t, business.DeliveryStatusDelivered, status)
		requireDelivery(t, store, "row", business.DeliveryStatusDelivered, "")
	})
	t.Run("the steward's confirmation came first", func(t *testing.T) {
		store := newRecorderCommandStore(t)
		createTypedRecord(t, store, "row", controlplaneTypes.CommandSyncConfig, business.DeliveryStatusPending)
		rec := get(t, store)
		service.ConfirmConfigSync(ctx, store, logging.NewNoopLogger(), syncReport("row", syncSteward, controlplaneTypes.EventCommandCompleted))
		status, err := service.MarkSent(ctx, store, rec)
		require.NoError(t, err)
		assert.Equal(t, business.DeliveryStatusAcknowledged, status)
		assert.Equal(t, business.DeliveryStatusAcknowledged, rec.DeliveryStatus)
		requireDelivery(t, store, "row", business.DeliveryStatusAcknowledged, "")
	})
	t.Run("the steward's rejection came first", func(t *testing.T) {
		store := newRecorderCommandStore(t)
		createTypedRecord(t, store, "row", controlplaneTypes.CommandSyncConfig, business.DeliveryStatusPending)
		rec := get(t, store)
		require.NoError(t, store.UpdateDeliveryStatus(ctx, "row", business.DeliveryStatusRejected, service.RejectionWrongSteward))
		status, err := service.MarkSent(ctx, store, rec)
		require.NoError(t, err)
		assert.Equal(t, business.DeliveryStatusRejected, status)
		assert.Equal(t, service.RejectionWrongSteward, rec.DeliveryDetail)
	})
	t.Run("a store fault is returned and leaves rec as it was", func(t *testing.T) {
		store := newRecorderCommandStore(t)
		createTypedRecord(t, store, "row", controlplaneTypes.CommandSyncConfig, business.DeliveryStatusPending)
		rec := get(t, store)
		status, err := service.MarkSent(ctx, failingStatusStore{store}, rec)
		require.Error(t, err)
		assert.Equal(t, business.DeliveryStatusPending, status)
		assert.Empty(t, rec.DeliveryDetail)
	})
}

func TestMarkNotSent(t *testing.T) {
	ctx := context.Background()
	notConnected := fmt.Errorf("steward s-1: %w", cpinterfaces.ErrStewardNotConnected)
	for _, tt := range []struct {
		name    string
		sendErr error
		detail  string
	}{
		{"not connected", notConnected, "steward_not_connected"},
		{"a peer node may have delivered it", fmt.Errorf("%w: %w", notConnected, cpinterfaces.ErrDeliveryOutcomeUnknown), "send_failed"},
		{"another error", errors.New("sign: key file /srv/keys/x"), "send_failed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := newRecorderCommandStore(t)
			createTypedRecord(t, store, "row", controlplaneTypes.CommandSyncConfig, business.DeliveryStatusPending)
			rec, err := store.GetCommandRecord(ctx, "row")
			require.NoError(t, err)
			require.NoError(t, service.MarkNotSent(ctx, store, rec, tt.sendErr))
			assert.Equal(t, tt.detail, rec.DeliveryDetail)
			requireDelivery(t, store, "row", business.DeliveryStatusPending, tt.detail)
		})
	}
	t.Run("the steward confirmed a send that seemed to fail", func(t *testing.T) {
		store := newRecorderCommandStore(t)
		createTypedRecord(t, store, "row", controlplaneTypes.CommandSyncConfig, business.DeliveryStatusPending)
		rec, err := store.GetCommandRecord(ctx, "row")
		require.NoError(t, err)
		service.ConfirmConfigSync(ctx, store, logging.NewNoopLogger(), syncReport("row", syncSteward, controlplaneTypes.EventCommandCompleted))
		require.NoError(t, service.MarkNotSent(ctx, store, rec, errors.New("stream broken")))
		assert.Equal(t, business.DeliveryStatusAcknowledged, rec.DeliveryStatus)
		assert.Empty(t, rec.DeliveryDetail)
	})
	t.Run("a store fault is returned", func(t *testing.T) {
		store := newRecorderCommandStore(t)
		createTypedRecord(t, store, "row", controlplaneTypes.CommandSyncConfig, business.DeliveryStatusPending)
		rec, err := store.GetCommandRecord(ctx, "row")
		require.NoError(t, err)
		require.Error(t, service.MarkNotSent(ctx, failingStatusStore{store}, rec, notConnected))
	})
}

// newSyncDrain returns a real store and a drain hook over it for one registered steward,
// whose receive side is handler.
func newSyncDrain(t *testing.T, handler func(context.Context, *controlplaneTypes.SignedCommand) error) (business.CommandStore, *service.PendingDeliveryDrainHook) {
	t.Helper()
	store, stewards := newDrainHookTestStores(t)
	require.NoError(t, stewards.RegisterSteward(context.Background(), &business.StewardRecord{
		ID: syncSteward, TenantID: "tenant-a", Status: business.StewardStatusActive,
	}))
	publisher := newDrainHookTestPublisherWithHandler(t, syncSteward, handler)
	return store, service.NewPendingDeliveryDrainHook(store, stewards, newDrainHookTestTenants(t), publisher, logging.NewNoopLogger())
}

func receiveID(t *testing.T, sent chan string) string {
	t.Helper()
	select {
	case id := <-sent:
		return id
	case <-time.After(10 * time.Second):
		t.Fatal("the steward received no command")
		return ""
	}
}

func requireNothingSent(t *testing.T, sent chan string) {
	t.Helper()
	select {
	case id := <-sent:
		t.Fatalf("no command expected, got %s", id)
	case <-time.After(200 * time.Millisecond):
	}
}

// A drained sync_config that the steward does not confirm is sent again on the next
// connect, each time under a new command ID, until a report settles the row.
func TestPendingDeliveryDrainHook_ConfigSyncIsRepeatedUntilConfirmed(t *testing.T) {
	ctx := context.Background()
	sent := make(chan string, 4)
	store, hook := newSyncDrain(t, func(_ context.Context, cmd *controlplaneTypes.SignedCommand) error {
		sent <- cmd.Command.ID
		return nil
	})
	createTypedRecord(t, store, "row", controlplaneTypes.CommandSyncConfig, business.DeliveryStatusPending)

	require.NoError(t, hook.OnConnect(ctx, syncSteward))
	first := receiveID(t, sent)
	requireDelivery(t, store, "row", business.DeliveryStatusPending, "sent_awaiting_steward")

	require.NoError(t, hook.OnConnect(ctx, syncSteward))
	second := receiveID(t, sent)
	assert.NotEqual(t, first, second)
	for _, id := range []string{first, second} {
		assert.NotEqual(t, "row", id, "a repeat never reuses the row's ID")
		assert.Equal(t, "row", service.DeliveryRowID(id))
	}

	service.ConfirmConfigSync(ctx, store, logging.NewNoopLogger(), syncReport(second, syncSteward, controlplaneTypes.EventCommandCompleted))
	requireDelivery(t, store, "row", business.DeliveryStatusAcknowledged, "")
	require.NoError(t, hook.OnConnect(ctx, syncSteward))
	requireNothingSent(t, sent)
}

// A real steward handler accepted the first send and its run failed. A repeat runs again,
// where a repeat under the first ID would be refused as a duplicate, and its completion
// settles the row.
func TestPendingDeliveryDrainHook_ConfigSyncRepeatRunsOnTheSteward(t *testing.T) {
	ctx := context.Background()
	var store business.CommandStore
	outcomes := make(chan controlplaneTypes.EventType, 4)
	handler, err := stewardcommands.New(&stewardcommands.Config{
		StewardID: syncSteward,
		Logger:    logging.NewNoopLogger(),
		OnStatus: func(ctx context.Context, ev *controlplaneTypes.Event) {
			ev.StewardID = syncSteward // the transport sets the authenticated identity
			service.ConfirmConfigSync(ctx, store, logging.NewNoopLogger(), ev)
			if ev.Type == controlplaneTypes.EventCommandCompleted || ev.Type == controlplaneTypes.EventCommandFailed {
				outcomes <- ev.Type
			}
		},
	})
	require.NoError(t, err)
	fail := true
	handler.RegisterHandler(controlplaneTypes.CommandSyncConfig, func(context.Context, *controlplaneTypes.Command) error {
		if fail {
			return errors.New("fetch failed")
		}
		return nil
	})
	outcome := func() controlplaneTypes.EventType {
		select {
		case o := <-outcomes:
			handler.Wait()
			return o
		case <-time.After(10 * time.Second):
			t.Fatal("the steward reported no outcome")
			return ""
		}
	}
	store, hook := newSyncDrain(t, handler.HandleCommand)
	createTypedRecord(t, store, "row", controlplaneTypes.CommandSyncConfig, business.DeliveryStatusPending)

	require.NoError(t, hook.OnConnect(ctx, syncSteward))
	require.Equal(t, controlplaneTypes.EventCommandFailed, outcome())
	pending, err := store.ListPendingDeliveries(ctx, syncSteward, []string{"tenant-a"})
	require.NoError(t, err)
	require.Len(t, pending, 1, "a failed sync is sent again on the next connect")

	fail = false
	require.NoError(t, hook.OnConnect(ctx, syncSteward))
	require.Equal(t, controlplaneTypes.EventCommandCompleted, outcome())
	requireDelivery(t, store, "row", business.DeliveryStatusAcknowledged, "")
}

// Every other command type keeps its row ID and is delivered by the send: a script or an
// upgrade must not run twice.
func TestPendingDeliveryDrainHook_OtherTypesAreSentOnce(t *testing.T) {
	ctx := context.Background()
	sent := make(chan string, 4)
	store, hook := newSyncDrain(t, func(_ context.Context, cmd *controlplaneTypes.SignedCommand) error {
		sent <- cmd.Command.ID
		return nil
	})
	createTypedRecord(t, store, "row", controlplaneTypes.CommandSyncDNA, business.DeliveryStatusPending)

	require.NoError(t, hook.OnConnect(ctx, syncSteward))
	assert.Equal(t, "row", receiveID(t, sent))
	requireDelivery(t, store, "row", business.DeliveryStatusDelivered, "")
	require.NoError(t, hook.OnConnect(ctx, syncSteward))
	requireNothingSent(t, sent)
}

// A steward that already holds the command ID of a sync_config may not have applied it,
// so the refusal does not settle the row, whether it names the row or a repeat.
func TestCommandRejectionRecorder_ConfigSyncDuplicateLeavesTheRowUnchanged(t *testing.T) {
	ctx := context.Background()
	store := newRecorderCommandStore(t)
	recorder := service.NewCommandRejectionRecorder(store, logging.NewNoopLogger())
	createTypedRecord(t, store, "row", controlplaneTypes.CommandSyncConfig, business.DeliveryStatusPending)
	require.NoError(t, store.UpdateDeliveryStatus(ctx, "row", business.DeliveryStatusPending, business.DeliveryDetailSentAwaitingSteward))

	for _, id := range []string{"row", service.RepeatCommandID("row")} {
		require.NoError(t, recorder.HandleResponse(ctx, rejectionResponse(id, syncSteward, service.RejectionDuplicateID)))
		requireDelivery(t, store, "row", business.DeliveryStatusPending, business.DeliveryDetailSentAwaitingSteward)
	}
	assert.Equal(t, int64(2), recorder.RejectionCounts()[service.RejectionDuplicateID])
}

// A refusal names the command ID the steward received, which for a repeat is not the row ID.
func TestCommandRejectionRecorder_RefusedRepeatSettlesItsRow(t *testing.T) {
	ctx := context.Background()
	store := newRecorderCommandStore(t)
	recorder := service.NewCommandRejectionRecorder(store, logging.NewNoopLogger())
	createTypedRecord(t, store, "row", controlplaneTypes.CommandSyncConfig, business.DeliveryStatusPending)

	require.NoError(t, recorder.HandleResponse(ctx, rejectionResponse(service.RepeatCommandID("row"), "steward-other", service.RejectionWrongSteward)))
	requireDelivery(t, store, "row", business.DeliveryStatusPending, "")
	require.NoError(t, recorder.HandleResponse(ctx, rejectionResponse(service.RepeatCommandID("row"), syncSteward, service.RejectionWrongSteward)))
	requireDelivery(t, store, "row", business.DeliveryStatusRejected, service.RejectionWrongSteward)
}

// A fence retry re-sends the refused command under the ID the steward refused, and the row
// of a sync_config still waits for the steward after it.
func TestCommandRejectionRecorder_FenceRetryOfConfigSyncAwaitsTheSteward(t *testing.T) {
	ctx := context.Background()
	const stewardID = "steward-retry-sync"
	f := newFenceRetryFixture(t, stewardID, 3, 6)
	createRecord(t, f.store, "rec-retry-sync", stewardID, business.DeliveryStatusPending)
	repeat := service.RepeatCommandID("rec-retry-sync")
	require.NoError(t, f.publisher.PublishCommandWithID(ctx, repeat, stewardID, controlplaneTypes.CommandSyncConfig, nil))

	assert.Equal(t, repeat, receiveID(t, f.accepted), "the re-send keeps the refused command's ID")
	require.Eventually(t, func() bool {
		rec, err := f.store.GetCommandRecord(ctx, "rec-retry-sync")
		return err == nil && rec.DeliveryStatus == business.DeliveryStatusPending &&
			rec.DeliveryDetail == business.DeliveryDetailSentAwaitingSteward
	}, 10*time.Second, 10*time.Millisecond)
}

// A repeat of a config push row asks the gate again: a push that was sent while its
// crossing was active is not repeated after the crossing ended.
func TestPushDeliveryGate_RepeatAsksAgain(t *testing.T) {
	f := newPushGateFixture(t, gatePushPayload())
	f.hook.SetPushDeliveryGate(f.server)
	f.storePush(t, business.PushCrossingBoundarySubject)
	f.grantOnMSP(t)
	f.connect(t)
	f.requireSent(t)

	require.NoError(t, f.crossings.RevokeTenantCrossing(context.Background(), "grant-1"))
	f.connect(t)
	requireNothingReceived(t, f.received)
	f.requireRow(t, business.DeliveryStatusRejected, business.DeliveryDetailPushCrossingNotActive)
}

// countingStatusStore is a real command store that counts its delivery-status writes.
type countingStatusStore struct {
	business.CommandStore
	writes int
}

func (c *countingStatusStore) UpdateDeliveryStatus(ctx context.Context, id string, status business.DeliveryStatus, detail string) error {
	c.writes++
	return c.CommandStore.UpdateDeliveryStatus(ctx, id, status, detail)
}

// A report the row already shows writes nothing: a steward cannot make the controller
// write the same row again and again.
func TestConfirmConfigSync_RepeatedReportWritesOnce(t *testing.T) {
	for _, typ := range []controlplaneTypes.EventType{controlplaneTypes.EventCommandFailed, controlplaneTypes.EventCommandCompleted} {
		t.Run(string(typ), func(t *testing.T) {
			store := &countingStatusStore{CommandStore: newRecorderCommandStore(t)}
			createTypedRecord(t, store, "row", controlplaneTypes.CommandSyncConfig, business.DeliveryStatusPending)
			for range 3 {
				service.ConfirmConfigSync(context.Background(), store, logging.NewNoopLogger(), syncReport("row", syncSteward, typ))
			}
			assert.Equal(t, 1, store.writes)
		})
	}
}

// createSyncRows stores pending config syncs for the steward, issued one second apart in
// the order of ids.
func createSyncRows(t *testing.T, store business.CommandStore, ids ...string) {
	t.Helper()
	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i, id := range ids {
		require.NoError(t, store.CreateCommandRecord(context.Background(), &business.CommandRecord{
			ID: id, Type: string(controlplaneTypes.CommandSyncConfig), StewardID: syncSteward, TenantID: "tenant-a",
			IssuedAt: issued.Add(time.Duration(i) * time.Second), DeliveryStatus: business.DeliveryStatusPending,
		}))
	}
}

// newIDDrain is newSyncDrain with a steward that passes on the command IDs it receives.
func newIDDrain(t *testing.T) (business.CommandStore, *service.PendingDeliveryDrainHook, chan string) {
	t.Helper()
	sent := make(chan string, 8)
	store, hook := newSyncDrain(t, func(_ context.Context, cmd *controlplaneTypes.SignedCommand) error {
		sent <- cmd.Command.ID
		return nil
	})
	return store, hook, sent
}

// Several config syncs of one steward are one sync on connect: only the newest row is
// sent, the others name the command that covers them, and its outcome is theirs.
func TestPendingDeliveryDrainHook_OneConfigSyncPerConnect(t *testing.T) {
	ctx := context.Background()
	const covered = "covered_by_command:"
	report := func(store business.CommandStore, commandID, stewardID string, typ controlplaneTypes.EventType) {
		service.ConfirmConfigSync(ctx, store, logging.NewNoopLogger(), syncReport(commandID, stewardID, typ))
	}
	connect := func(t *testing.T, hook *service.PendingDeliveryDrainHook, sent chan string, wantRow string) string {
		t.Helper()
		require.NoError(t, hook.OnConnect(ctx, syncSteward))
		id := receiveID(t, sent)
		requireNothingSent(t, sent)
		require.Equal(t, wantRow, service.DeliveryRowID(id))
		return id
	}

	t.Run("completed", func(t *testing.T) {
		store, hook, sent := newIDDrain(t)
		createSyncRows(t, store, "row-1", "row-2", "row-3")
		id := connect(t, hook, sent, "row-3")
		requireDelivery(t, store, "row-1", business.DeliveryStatusPending, covered+id)
		requireDelivery(t, store, "row-2", business.DeliveryStatusPending, covered+id)
		requireDelivery(t, store, "row-3", business.DeliveryStatusPending, "sent_awaiting_steward")

		report(store, id, "steward-other", controlplaneTypes.EventCommandCompleted)
		requireDelivery(t, store, "row-1", business.DeliveryStatusPending, covered+id)

		report(store, id, syncSteward, controlplaneTypes.EventCommandCompleted)
		for _, row := range []string{"row-1", "row-2", "row-3"} {
			requireDelivery(t, store, row, business.DeliveryStatusAcknowledged, "")
		}
		require.NoError(t, hook.OnConnect(ctx, syncSteward))
		requireNothingSent(t, sent)
	})
	t.Run("failed keeps every row for the next connect", func(t *testing.T) {
		store, hook, sent := newIDDrain(t)
		createSyncRows(t, store, "row-1", "row-2", "row-3")
		first := connect(t, hook, sent, "row-3")
		report(store, first, syncSteward, controlplaneTypes.EventCommandFailed)
		requireDelivery(t, store, "row-1", business.DeliveryStatusPending, covered+first)
		requireDelivery(t, store, "row-2", business.DeliveryStatusPending, covered+first)
		requireDelivery(t, store, "row-3", business.DeliveryStatusPending, "steward_reported_failure")

		second := connect(t, hook, sent, "row-3")
		requireDelivery(t, store, "row-1", business.DeliveryStatusPending, covered+second)
	})
	t.Run("a row created after the send is not covered", func(t *testing.T) {
		store, hook, sent := newIDDrain(t)
		createSyncRows(t, store, "row-1", "row-2")
		id := connect(t, hook, sent, "row-2")
		// Issued by a node whose clock is behind: its time says nothing.
		createSyncRows(t, store, "row-late")
		report(store, id, syncSteward, controlplaneTypes.EventCommandCompleted)
		requireDelivery(t, store, "row-1", business.DeliveryStatusAcknowledged, "")
		requireDelivery(t, store, "row-late", business.DeliveryStatusPending, "")
	})
	t.Run("an older command does not settle what a newer one covers", func(t *testing.T) {
		store, hook, sent := newIDDrain(t)
		createSyncRows(t, store, "row-1", "row-2")
		older := connect(t, hook, sent, "row-2")
		newer := connect(t, hook, sent, "row-2")
		report(store, older, syncSteward, controlplaneTypes.EventCommandCompleted)
		requireDelivery(t, store, "row-2", business.DeliveryStatusAcknowledged, "")
		requireDelivery(t, store, "row-1", business.DeliveryStatusPending, covered+newer)
		// The newer one still settles them, though its own row is settled already.
		report(store, newer, syncSteward, controlplaneTypes.EventCommandCompleted)
		requireDelivery(t, store, "row-1", business.DeliveryStatusAcknowledged, "")
	})
	t.Run("a send that fails keeps every row", func(t *testing.T) {
		store, stewards := newDrainHookTestStores(t)
		require.NoError(t, stewards.RegisterSteward(ctx, &business.StewardRecord{
			ID: syncSteward, TenantID: "tenant-a", Status: business.StewardStatusActive,
		}))
		elsewhere, _ := newDrainHookTestPublisher(t, "steward-elsewhere")
		hook := service.NewPendingDeliveryDrainHook(store, stewards, newDrainHookTestTenants(t), elsewhere, logging.NewNoopLogger())
		createSyncRows(t, store, "row-1", "row-2")
		require.NoError(t, hook.OnConnect(ctx, syncSteward))

		publisher, received := newDrainHookTestPublisher(t, syncSteward)
		hook.SetPublisher(publisher)
		require.NoError(t, hook.OnConnect(ctx, syncSteward))
		select {
		case cmd := <-received:
			requireDelivery(t, store, "row-1", business.DeliveryStatusPending, covered+cmd.Command.ID)
			requireDelivery(t, store, "row-2", business.DeliveryStatusPending, "sent_awaiting_steward")
		case <-time.After(10 * time.Second):
			t.Fatal("the steward received no command")
		}
		requireNothingReceived(t, received)
	})
}

// A config push row is sent by itself also when other config syncs wait beside it: its own
// execution status is measured by its command ID.
func TestPendingDeliveryDrainHook_PushRowIsNotCovered(t *testing.T) {
	ctx := context.Background()
	f := newPushGateFixture(t, gatePushPayload())
	f.hook.SetPushDeliveryGate(f.server)
	f.storePush(t, business.PushCrossingBoundaryExempt)
	store := f.stores.GetCommandStore()
	issued := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) // before the push row and, for row-2, after it
	for id, at := range map[string]time.Time{"row-1": issued, "row-2": time.Now().Add(time.Hour)} {
		require.NoError(t, store.CreateCommandRecord(ctx, &business.CommandRecord{
			ID: id, Type: string(controlplaneTypes.CommandSyncConfig), StewardID: gateTestSteward,
			TenantID: "client-1", IssuedAt: at, DeliveryStatus: business.DeliveryStatusPending,
		}))
	}

	f.connect(t)
	ids := map[string]string{}
	for range 2 {
		select {
		case cmd := <-f.received:
			ids[service.DeliveryRowID(cmd.Command.ID)] = cmd.Command.ID
		case <-time.After(10 * time.Second):
			t.Fatalf("the steward received only %v", ids)
		}
	}
	requireNothingReceived(t, f.received)
	require.Contains(t, ids, gateTestCommand)
	require.Contains(t, ids, "row-2")

	service.ConfirmConfigSync(ctx, store, logging.NewNoopLogger(), syncReport(ids["row-2"], gateTestSteward, controlplaneTypes.EventCommandCompleted))
	requireDelivery(t, store, "row-1", business.DeliveryStatusAcknowledged, "")
	requireDelivery(t, store, "row-2", business.DeliveryStatusAcknowledged, "")
	f.requireRow(t, business.DeliveryStatusPending, "sent_awaiting_steward")
}

// The command ID in a refusal comes from the steward. However it varies the suffix of a
// repeat, the retries it causes come from the one budget of the row.
func TestCommandRejectionRecorder_FenceBudgetIsPerRow(t *testing.T) {
	ctx := context.Background()
	const stewardID = "steward-suffix"
	f := newFenceRetryFixture(t, stewardID, 6, 6)
	createRecord(t, f.store, "rec-suffix", stewardID, business.DeliveryStatusPending)

	for range commands.MaxFenceRetries {
		require.NoError(t, f.recorder.HandleResponse(ctx, rejectionResponse(service.RepeatCommandID("rec-suffix"), stewardID, service.RejectionTermFenced)))
	}
	require.Eventually(t, func() bool { return f.terms.calls.Load() == commands.MaxFenceRetries }, 10*time.Second, 10*time.Millisecond)
	for range 3 {
		require.NoError(t, f.recorder.HandleResponse(ctx, rejectionResponse(service.RepeatCommandID("rec-suffix"), stewardID, service.RejectionTermFenced)))
	}
	requireDelivery(t, f.store, "rec-suffix", business.DeliveryStatusRejected, service.RejectionTermFenced)
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, int64(commands.MaxFenceRetries), f.terms.calls.Load(), "nothing is sent once the budget is spent")
}

// Only a sync_config is ever sent under a repeat's ID. A refusal that names a suffixed ID
// of a script row is about no command the controller sent: a script must not run again.
func TestCommandRejectionRecorder_SuffixedIDOfAnotherTypeIsUnknown(t *testing.T) {
	ctx := context.Background()
	const stewardID = "steward-script"
	f := newFenceRetryFixture(t, stewardID, 6, 6)
	createRecordOfType(t, f.store, "rec-script", stewardID, controlplaneTypes.CommandExecuteScript, business.DeliveryStatusDelivered)

	for _, reason := range []string{service.RejectionTermFenced, service.RejectionWrongSteward, service.RejectionDuplicateID} {
		require.NoError(t, f.recorder.HandleResponse(ctx, rejectionResponse(service.RepeatCommandID("rec-script"), stewardID, reason)))
	}
	time.Sleep(100 * time.Millisecond)
	assert.Zero(t, f.terms.calls.Load(), "nothing is sent")
	requireDelivery(t, f.store, "rec-script", business.DeliveryStatusDelivered, "")
}

// The row of a fence retry that could not be sent says so by code; the transport's own
// error text stays out of the row, which is readable through the API.
func TestCommandRejectionRecorder_FailedFenceRetryOfConfigSync(t *testing.T) {
	ctx := context.Background()
	store := newRecorderCommandStore(t)
	recorder := service.NewCommandRejectionRecorder(store, logging.NewNoopLogger())
	recorder.SetRetrier(newDrainHookTestPublisherWithConfig(t, "steward-elsewhere",
		func(context.Context, *controlplaneTypes.SignedCommand) error { return nil },
		func(cfg *commands.Config) { cfg.FenceRetryDelay = 10 * time.Millisecond }))
	createTypedRecord(t, store, "row", controlplaneTypes.CommandSyncConfig, business.DeliveryStatusPending)

	require.NoError(t, recorder.HandleResponse(ctx, rejectionResponse("row", syncSteward, service.RejectionTermFenced)))
	require.Eventually(t, func() bool {
		rec, err := store.GetCommandRecord(ctx, "row")
		return err == nil && rec.DeliveryDetail != ""
	}, 10*time.Second, 10*time.Millisecond)
	requireDelivery(t, store, "row", business.DeliveryStatusPending, "steward_not_connected")
}
