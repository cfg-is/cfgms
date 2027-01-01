// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/features/controller/service"
	controlplaneInterfaces "github.com/cfgis/cfgms/pkg/controlplane/interfaces"
	controlplaneTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// TestSyncStewardConfig_PublishesUnderRecordID proves the effective-config sync
// sends its command under the delivery record's ID (Issue #4865).
func TestSyncStewardConfig_PublishesUnderRecordID(t *testing.T) {
	cp := &syncedControlPlane{}
	server, commandStore := makePushServerWithCommandStore(t, cp)
	cp.wg.Add(1)

	server.syncStewardConfig(context.Background(), "steward-sync-1", "tenant-test", "tester")

	records, err := commandStore.ListCommandsByDevice(context.Background(), "steward-sync-1")
	require.NoError(t, err)
	var ids []string
	for _, r := range records {
		if strings.HasPrefix(r.ID, "cfg-effective-") {
			ids = append(ids, r.ID)
		}
	}
	require.Len(t, ids, 1)
	assert.Equal(t, ids[0], cp.CommandIDFor("steward-sync-1"))
}

// TestHandleUpdateStewardConfig_PublishesUnderRecordID proves a config upload
// returns a command_id equal to the Command.ID the steward received.
func TestHandleUpdateStewardConfig_PublishesUnderRecordID(t *testing.T) {
	cp := &syncedControlPlane{}
	server, _ := makePushServerWithCommandStore(t, cp)
	// The upload sends one command under the delivery record ID, and the
	// save=deploy fan-out sends a second under a generated ID.
	cp.wg.Add(2)

	payload := validPushPayload()
	stewardID := registerActiveSteward(t, server.controllerService, "upd-dna-1", payload.TenantID)

	body := requiredModulesValidCfgBody(t, stewardID, nil)
	req := httptest.NewRequest("PUT", "/api/v1/stewards/"+stewardID+"/config", bytes.NewReader(body))
	req = mux.SetURLVars(withScopedPrincipal(req, payload.TenantID), map[string]string{"id": stewardID})
	req.Header.Set("Content-Type", "application/yaml")
	rec := httptest.NewRecorder()
	server.handleUpdateStewardConfig(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())

	var resp struct {
		Data map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	commandID, _ := resp.Data["command_id"].(string)
	require.NotEmpty(t, commandID)
	assert.Contains(t, cp.CommandIDsFor(stewardID), commandID)

	prefix := "cfg-update-" + stewardID + "-"
	require.True(t, strings.HasPrefix(commandID, prefix), "command_id %q must start with %q", commandID, prefix)
	_, err := uuid.Parse(strings.TrimPrefix(commandID, prefix))
	assert.NoError(t, err, "command_id suffix must be a UUID: %q", commandID)
}

// TestSyncStewardConfig_SameStewardBackToBackIDsUnique proves back-to-back syncs
// for one steward each get a distinct record ID that does not depend on the wall
// clock, so a coarse clock can never collide on the command_records primary key
// and drop a sync.
func TestSyncStewardConfig_SameStewardBackToBackIDsUnique(t *testing.T) {
	t.Parallel()
	const (
		stewardID = "steward-b2b"
		syncs     = 200
	)
	server := setupTagServer(t)
	cp, store := newSyncRecorder(t, server)

	for i := 0; i < syncs; i++ {
		server.syncStewardConfig(context.Background(), stewardID, "test-tenant", "tester")
	}

	recs := syncConfigRecords(t, store, stewardID)
	require.Len(t, recs, syncs)
	require.Len(t, cp.ReceivedIDs(), syncs)

	prefix := "cfg-effective-" + stewardID + "-"
	seen := make(map[string]struct{}, syncs)
	for _, rec := range recs {
		_, dup := seen[rec.ID]
		assert.False(t, dup, "duplicate record ID %q", rec.ID)
		seen[rec.ID] = struct{}{}
		require.True(t, strings.HasPrefix(rec.ID, prefix), "record ID %q must start with %q", rec.ID, prefix)
		_, err := uuid.Parse(strings.TrimPrefix(rec.ID, prefix))
		assert.NoError(t, err, "record ID suffix must be a UUID: %q", rec.ID)
	}
	assert.Len(t, seen, syncs)
}

// answeringControlPlane is a control plane whose steward reports each command completed
// before the send returns.
type answeringControlPlane struct {
	syncedControlPlane
	store business.CommandStore
}

func (c *answeringControlPlane) SendCommand(ctx context.Context, cmd *controlplaneTypes.SignedCommand) error {
	service.ConfirmConfigSync(ctx, c.store, logging.NewNoopLogger(), &controlplaneTypes.Event{
		Type: controlplaneTypes.EventCommandCompleted, StewardID: cmd.Command.StewardID, CommandID: cmd.Command.ID,
	})
	return c.syncedControlPlane.SendCommand(ctx, cmd)
}

// A steward that confirms before the sender's own write: the confirmation stays, and every
// sender answers with it.
func TestConfigDelivery_ConfirmationBeforeTheSendersWrite(t *testing.T) {
	cp := &answeringControlPlane{}
	server, store := makePushServerWithCommandStore(t, cp)
	cp.store = store
	cp.wg.Add(4) // upload, its save=deploy fan-out, workflow sync, push
	payload := validPushPayload()
	stewardID := registerActiveSteward(t, server.controllerService, "answers-dna-1", payload.TenantID)

	req := httptest.NewRequest("PUT", "/c", bytes.NewReader(requiredModulesValidCfgBody(t, stewardID, nil)))
	req = mux.SetURLVars(withScopedPrincipal(req, payload.TenantID), map[string]string{"id": stewardID})
	req.Header.Set("Content-Type", "application/yaml")
	rec := httptest.NewRecorder()
	server.handleUpdateStewardConfig(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var upload struct {
		Data map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &upload))
	assert.Equal(t, "acknowledged", upload.Data["delivery_status"])
	assert.NotContains(t, upload.Data, "delivery_detail")

	server.SyncStewardConfigForWorkflow(context.Background(), payload.TenantID, stewardID)

	rec = httptest.NewRecorder()
	server.handleConfigPush(rec, withScopedPrincipal(newPushRequest(t, payload), payload.TenantID))
	require.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
	var pushed ConfigPushResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &pushed))
	require.Len(t, pushed.Deliveries, 1)
	assert.Equal(t, "acknowledged", pushed.Deliveries[0].Status)
	assert.Empty(t, pushed.Deliveries[0].Detail)

	issuers := map[string]int{}
	for _, r := range syncConfigRecords(t, store, stewardID) {
		assert.Equal(t, business.DeliveryStatusAcknowledged, r.DeliveryStatus, r.ID)
		assert.Equal(t, payload.TenantID, r.TenantID)
		issuers[r.IssuedBy]++
	}
	assert.Equal(t, 1, issuers["workflow"], "a workflow step's sync has its own delivery record")
}

// A send that fails leaves the record pending with a code for the reason. A steward that is not
// connected is an expected state and is not logged as a warning; any other failure is.
func TestSyncStewardConfig_FailedSendStaysPending(t *testing.T) {
	for _, tt := range []struct {
		name    string
		sendErr error
		detail  string
		warned  bool
	}{
		{"steward not connected", fmt.Errorf("steward s-1 %w", controlplaneInterfaces.ErrStewardNotConnected), "steward_not_connected", false},
		{"a peer node may have delivered it", fmt.Errorf("forward: %w: %w", controlplaneInterfaces.ErrStewardNotConnected, controlplaneInterfaces.ErrDeliveryOutcomeUnknown), "send_failed", true},
		{"another failure", errors.New("stream broken"), "send_failed", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cp := &failingControlPlane{sendErr: tt.sendErr}
			cp.wg.Add(1)
			logger := logging.NewCapturingLogger()
			server, store := makeLoggedPushServerWithCommandStore(t, cp, logger)

			server.syncStewardConfig(context.Background(), "s-1", "tenant-test", "tester")

			recs := syncConfigRecords(t, store, "s-1")
			require.Len(t, recs, 1)
			assert.Equal(t, business.DeliveryStatusPending, recs[0].DeliveryStatus)
			assert.Equal(t, tt.detail, recs[0].DeliveryDetail, "a code, never the transport's own text")
			_, warned := logger.FindWarn("Failed to trigger config sync after config update")
			assert.Equal(t, tt.warned, warned)
			_, debugged := logger.FindDebug("Config sync waits for the steward to connect")
			assert.Equal(t, !tt.warned, debugged)
		})
	}
}

// A workflow step delivers only to a steward of its own tenant. One this node does not
// know is still recorded: its delivery waits for the connect.
func TestSyncStewardConfigForWorkflow_OnlyInTheStewardsTenant(t *testing.T) {
	cp := &syncedControlPlane{}
	cp.wg.Add(2)
	server, store := makePushServerWithCommandStore(t, cp)
	stewardID := registerActiveSteward(t, server.controllerService, "wf-tenant-dna-1", "tenant-test")

	server.SyncStewardConfigForWorkflow(context.Background(), "tenant-other", stewardID)
	assert.Empty(t, syncConfigRecords(t, store, stewardID))
	assert.Empty(t, cp.ReceivedIDs())

	server.SyncStewardConfigForWorkflow(context.Background(), "tenant-test", stewardID)
	assert.Len(t, syncConfigRecords(t, store, stewardID), 1)
	server.SyncStewardConfigForWorkflow(context.Background(), "tenant-test", "s-unknown")
	assert.Len(t, syncConfigRecords(t, store, "s-unknown"), 1)
}
