// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package client exercises the on-(re)connect config sync introduced in Issue #1720.
//
// When a steward reconnects after being offline, it calls syncConfigNow to pull
// any config that was stored by the controller during the offline window.
package client

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/steward/execution"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	dpTypes "github.com/cfgis/cfgms/pkg/dataplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// configReturnSession overrides ReceiveConfig to return a real signed-config payload.
type configReturnSession struct {
	testDataPlaneSession
	transfer *dpTypes.ConfigTransfer
	// err, when set, is returned by ReceiveConfig instead of transfer.
	err error
}

func (s *configReturnSession) ReceiveConfig(_ context.Context) (*dpTypes.ConfigTransfer, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.transfer, nil
}

// marshalSignedConfig signs the protobuf configuration through the production
// helper and returns the payload that the controller signs again at transport.
func marshalSignedConfig(
	t *testing.T,
	signer signature.Signer,
	config *controllerpb.StewardConfig,
) []byte {
	t.Helper()
	protoConfig, err := signature.SignProtoConfig(signer, config)
	require.NoError(t, err)
	data, err := proto.Marshal(protoConfig)
	require.NoError(t, err)
	return data
}

func buildMinimalSignedConfigBytes(
	t *testing.T,
	signer signature.Signer,
	stewardID string,
) []byte {
	t.Helper()
	return marshalSignedConfig(t, signer, &controllerpb.StewardConfig{
		Steward: &controllerpb.StewardSettings{Id: stewardID},
	})
}

// buildSignedConfigTransfer exercises the same detached-signature format used
// by the production controller transport.
func buildSignedConfigTransfer(
	t *testing.T,
	signer signature.Signer,
	data []byte,
	version string,
) *dpTypes.ConfigTransfer {
	t.Helper()
	sig, err := signer.Sign(data)
	require.NoError(t, err)
	sigJSON, err := json.Marshal(sig)
	require.NoError(t, err)
	return &dpTypes.ConfigTransfer{
		Data:      data,
		Version:   version,
		Signature: sigJSON,
	}
}

// TestSyncConfigNow_AppliesConfigAndPublishesStatus verifies that syncConfigNow
// pulls config from the data plane, applies it via the executor, and publishes a
// config-applied event to the control plane. This is the core mechanism that delivers
// deferred config to a reconnecting steward (Issue #1720).
func TestSyncConfigNow_AppliesConfigAndPublishesStatus(t *testing.T) {
	const stewardID = "steward-sync-on-connect"
	_, signer, certPEM := newSigningCA(t)
	configData := buildMinimalSignedConfigBytes(t, signer, stewardID)

	sess := &configReturnSession{
		testDataPlaneSession: *newTestSession(),
		transfer:             buildSignedConfigTransfer(t, signer, configData, "v-deferred-1"),
	}

	exec, err := execution.NewExecutor(&execution.ExecutorConfig{Logger: newTestLogger(t)})
	require.NoError(t, err)

	capture := newEventCapture()
	c := newMinimalClientWithCP(t, sess, exec, capture, stewardID, "tenant-sync-test")
	c.signingCertPEMs = []string{certPEM}

	err = c.syncConfigNow(context.Background(), "on-connect", nil)
	require.NoError(t, err, "syncConfigNow must succeed for a valid stored config")

	// Verify config-applied event published.
	events := drainEvents(capture.events)
	var configApplied bool
	for _, evt := range events {
		if evt.Type == cpTypes.EventConfigApplied {
			configApplied = true
			break
		}
	}
	assert.True(t, configApplied,
		"a config-applied event must be published after syncConfigNow completes; got types: %v",
		func() []cpTypes.EventType {
			var types []cpTypes.EventType
			for _, e := range events {
				types = append(types, e.Type)
			}
			return types
		}())
}

// TestSyncConfigNow_NilExecutor_ReturnsError verifies that syncConfigNow returns
// an error (rather than panicking) when the config executor has not yet been
// initialized. This guards the case where syncConfigNow is called before
// InitializeConfigExecutor in an unexpected ordering.
func TestSyncConfigNow_NilExecutor_ReturnsError(t *testing.T) {
	const stewardID = "steward-nil-exec"
	_, signer, certPEM := newSigningCA(t)
	configData := buildMinimalSignedConfigBytes(t, signer, stewardID)

	sess := &configReturnSession{
		testDataPlaneSession: *newTestSession(),
		transfer:             buildSignedConfigTransfer(t, signer, configData, "v-nil-exec"),
	}

	capture := newEventCapture()
	// Create client WITHOUT an executor (configExecutor == nil).
	c := &TransportClient{
		stewardID:        stewardID,
		tenantID:         "tenant-nil-exec",
		heartbeatStop:    make(chan struct{}),
		convergenceStop:  make(chan struct{}),
		convergeInterval: 30 * time.Minute,
		signingCertPEMs:  []string{certPEM},
		logger:           newTestLogger(t),
	}
	c.mu.Lock()
	c.controlPlane = capture
	c.dataPlaneSession = sess
	c.mu.Unlock()

	err := c.syncConfigNow(context.Background(), "test", nil)
	require.Error(t, err, "syncConfigNow must return error when executor is not initialized")
	assert.Contains(t, err.Error(), "executor",
		"error message should mention the missing executor")
}

// newErrorSyncClient builds a client without an executor whose data-plane
// session fails ReceiveConfig with recvErr, logging to a CapturingLogger.
func newErrorSyncClient(recvErr error) (*TransportClient, *logging.CapturingLogger) {
	capLog := logging.NewCapturingLogger()
	sess := &configReturnSession{testDataPlaneSession: *newTestSession(), err: recvErr}
	c := &TransportClient{
		stewardID:        "steward-recv-err",
		tenantID:         "tenant-recv-err",
		heartbeatStop:    make(chan struct{}),
		convergenceStop:  make(chan struct{}),
		convergeInterval: 30 * time.Minute,
		logger:           capLog,
	}
	c.mu.Lock()
	c.dataPlaneSession = sess
	c.mu.Unlock()
	return c, capLog
}

// TestSyncConfigNow_NoConfigurationIsInfoNotError verifies that a NotFound from
// the controller (no configuration assigned yet) is a normal state: syncConfigNow
// returns nil and logs an Info entry, never an Error.
func TestSyncConfigNow_NoConfigurationIsInfoNotError(t *testing.T) {
	recvErr := fmt.Errorf("sync config stream: %w", status.Error(codes.NotFound, "No configuration found for steward"))
	c, capLog := newErrorSyncClient(recvErr)

	err := c.syncConfigNow(context.Background(), "cmd-no-config", nil)
	require.NoError(t, err)

	entry, found := capLog.FindInfo("No configuration assigned to this steward yet")
	require.True(t, found, "an Info entry must record the no-configuration state")
	assert.Equal(t, "cmd-no-config", entry["command_id"])
	assert.Equal(t, 0, capLog.ErrorCount(), "no Error may be logged for the no-configuration state")
}

// TestSyncConfigNow_OtherRetrievalErrorStillLogsError verifies that a
// non-NotFound retrieval failure is still reported as an error and logged.
func TestSyncConfigNow_OtherRetrievalErrorStillLogsError(t *testing.T) {
	recvErr := fmt.Errorf("sync config stream: %w", status.Error(codes.Internal, "controller fault"))
	c, capLog := newErrorSyncClient(recvErr)

	err := c.syncConfigNow(context.Background(), "cmd-other-err", nil)
	require.Error(t, err)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Contains(t, err.Error(), "config retrieval failed")

	_, found := capLog.FindError("Failed to retrieve configuration")
	assert.True(t, found, "an Error entry must record the retrieval failure")
}
