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
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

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

// TestSyncConfigNow_NoConfigurationEverAssignedIsInfo verifies that a NotFound
// from the controller for a steward that never had a configuration is a normal
// state: syncConfigNow returns nil and logs the never-assigned Info entry,
// never an Error, and the heartbeat reports the launcher placement state "none".
func TestSyncConfigNow_NoConfigurationEverAssignedIsInfo(t *testing.T) {
	recvErr := fmt.Errorf("sync config stream: %w", status.Error(codes.NotFound, "No configuration found for steward"))
	c, capLog := newErrorSyncClient(recvErr)

	err := c.syncConfigNow(context.Background(), "cmd-no-config", nil)
	require.NoError(t, err)

	entry, found := capLog.FindInfo(logNoConfigurationAssigned)
	require.True(t, found, "an Info entry must record the no-configuration state")
	assert.Equal(t, "cmd-no-config", entry["command_id"])
	_, removed := capLog.FindWarn(logConfigurationRemoved)
	assert.False(t, removed, "nothing was in force, so nothing is reported removed")
	assert.Equal(t, 0, capLog.WarnCount(), "the never-assigned state is not a warning")
	assert.Equal(t, 0, capLog.ErrorCount(), "no Error may be logged for the no-configuration state")
	assertPlacementNone(t, c)
}

// deliverStewardSettings makes the client's data plane deliver a signed config
// with settings (through the real signature check and FromProto) to a fresh
// executor, and returns the session so a test can make a later pull fail.
func deliverStewardSettings(t *testing.T, c *TransportClient, settings *controllerpb.StewardSettings) *configReturnSession {
	t.Helper()
	_, signer, certPEM := newSigningCA(t)
	data := marshalSignedConfig(t, signer, &controllerpb.StewardConfig{Steward: settings})
	sess := &configReturnSession{
		testDataPlaneSession: *newTestSession(),
		transfer:             buildSignedConfigTransfer(t, signer, data, "v-delivered-1"),
	}
	exec, err := execution.NewExecutor(&execution.ExecutorConfig{Logger: newTestLogger(t)})
	require.NoError(t, err)
	c.mu.Lock()
	c.configExecutor = exec
	c.controlPlane = newEventCapture()
	c.dataPlaneSession = sess
	c.signingCertPEMs = []string{certPEM}
	c.mu.Unlock()
	return sess
}

// assertPlacementNone proves the heartbeat reports no launcher declaration:
// the placement state "none", no declared version and no error.
func assertPlacementNone(t *testing.T, c *TransportClient) {
	t.Helper()
	declared, state, reason := c.launcherPlacement()
	assert.Equal(t, "", declared)
	assert.Equal(t, cpTypes.LauncherPlacementNone, state)
	assert.Equal(t, "", reason)
}

// appliedLauncherConfig delivers and applies a config declaring launcher
// placeVersion with a converge interval and drift modes on a launcher fixture
// whose steward has just started, so the placement the apply starts waits for
// the steward to settle. It returns the session and the settle-wait release.
func appliedLauncherConfig(t *testing.T, f launcherFixture) (*configReturnSession, func()) {
	t.Helper()
	waits, fire := f.holdSettleWait(t)
	sess := deliverStewardSettings(t, f.c, &controllerpb.StewardSettings{
		Id:                     f.c.stewardID,
		DesiredLauncherVersion: placeVersion,
		ConvergeInterval:       durationpb.New(5 * time.Minute),
		DriftMode:              "monitor",
	})
	require.NoError(t, f.c.syncConfigNow(context.Background(), "sync_config", nil))
	awaitSettleWait(t, waits)
	require.NotEmpty(t, f.c.lastConfigYAML, "the delivered config is in force")
	f.c.mu.RLock()
	require.Equal(t, 5*time.Minute, f.c.convergeInterval)
	f.c.mu.RUnlock()
	return sess, fire
}

// TestSyncConfigNow_RemovedConfigurationIsNoLongerEnforced: when the controller
// answers NotFound after a config was applied (its last document was deleted
// or its only declaration halted), the steward drops that config: no
// convergence tick applies it again, the placement waiting for the steward to
// settle does not act, the heartbeat reports the placement state "none", and
// the interval and the downgrade authorization are the ones it started with.
func TestSyncConfigNow_RemovedConfigurationIsNoLongerEnforced(t *testing.T) {
	for _, local := range []bool{false, true} {
		t.Run(fmt.Sprintf("local allow_downgrade %t", local), func(t *testing.T) {
			f := validLauncherFixture(t)
			capLog := logging.NewCapturingLogger()
			f.c.logger = capLog
			f.c.localUpgradeAllowDowngrade = local
			sess, fire := appliedLauncherConfig(t, f)
			f.c.mu.Lock()
			f.c.upgradeAllowDowngrade = !local
			f.c.mu.Unlock()

			sess.err = fmt.Errorf("failed to receive config chunk: %w", status.Error(codes.NotFound, "No configuration found for steward"))
			require.NoError(t, f.c.syncConfigNow(context.Background(), "cmd-removed", nil))

			entry, found := capLog.FindWarn(logConfigurationRemoved)
			require.True(t, found, "the removal of the config in force is logged as a warning")
			assert.Equal(t, "cmd-removed", entry["command_id"])
			_, never := capLog.FindInfo(logNoConfigurationAssigned)
			assert.False(t, never, "a config was in force, so this is not the never-assigned case")
			assert.Equal(t, 0, capLog.ErrorCount())
			assert.Empty(t, f.c.lastConfigYAML, "the removed config is not kept for re-convergence")
			assert.Empty(t, f.c.lastConfigVersion)
			f.c.mu.RLock()
			assert.Equal(t, local, f.c.upgradeAllowDowngrade, "the steward.cfg downgrade authorization is in force again")
			assert.Equal(t, defaultConvergeInterval, f.c.convergeInterval)
			f.c.mu.RUnlock()
			assertPlacementNone(t, f.c)

			fire()
			f.waitLauncherConvergence(t)
			require.NoError(t, f.c.TriggerConvergence(context.Background()))
			_, refetched := capLog.FindInfo(logRefetchRemovedConfig)
			assert.True(t, refetched, "a convergence tick pulls the configuration again")
			_, none := capLog.FindInfo(logNoConfigurationAssigned)
			assert.True(t, none, "the controller still answers no configuration")
			assert.Empty(t, f.c.lastConfigYAML, "a convergence tick has no config to apply")
			assert.Empty(t, f.rec.seen(), "the removed declaration is never fetched")
			f.assertNoLauncherChange(t)
			assertPlacementNone(t, f.c)
		})
	}
}

// TestSyncConfigNow_RetrievalFaultKeepsConfiguration: every config sync failure
// other than NotFound keeps the config in force and fails the sync: the
// declaration still stands, so the waiting placement goes ahead, and a
// convergence tick applies the config again.
func TestSyncConfigNow_RetrievalFaultKeepsConfiguration(t *testing.T) {
	cases := map[string]func(t *testing.T, c *TransportClient, sess *configReturnSession){
		"unknown steward (FailedPrecondition)": failWith(status.Error(codes.FailedPrecondition, "Steward not found")),
		"cross-tenant (PermissionDenied)":      failWith(status.Error(codes.PermissionDenied, "Cross-tenant access denied")),
		"controller fault (Internal)":          failWith(status.Error(codes.Internal, "failed to get configuration")),
		"controller unavailable (Unavailable)": failWith(status.Error(codes.Unavailable, "connection refused")),
		"deadline (DeadlineExceeded)":          failWith(status.Error(codes.DeadlineExceeded, "context deadline exceeded")),
		"cancelled (Canceled)":                 failWith(status.Error(codes.Canceled, "context canceled")),
		"unauthenticated (Unauthenticated)":    failWith(status.Error(codes.Unauthenticated, "steward identity not verified")),
		"rate limited (ResourceExhausted)":     failWith(status.Error(codes.ResourceExhausted, "too many config requests")),
		"bad request (InvalidArgument)":        failWith(status.Error(codes.InvalidArgument, "invalid steward ID")),
		"older controller (Unimplemented)":     failWith(status.Error(codes.Unimplemented, "unknown method SyncConfig")),
		"unknown fault (Unknown)":              failWith(status.Error(codes.Unknown, "unexpected stream error")),
		"aborted (Aborted)":                    failWith(status.Error(codes.Aborted, "config stream aborted")),
		"transport error":                      failWith(errors.New("stream reset by peer")),
		"missing session": func(_ *testing.T, c *TransportClient, _ *configReturnSession) {
			c.mu.Lock()
			c.dataPlaneSession = nil
			c.mu.Unlock()
		},
		"signature failure (DataLoss)": func(t *testing.T, _ *TransportClient, sess *configReturnSession) {
			_, other, _ := newSigningCA(t)
			sess.transfer = buildSignedConfigTransfer(t, other, sess.transfer.Data, "v-delivered-2")
		},
	}
	for name, breakPull := range cases {
		t.Run(name, func(t *testing.T) {
			f := validLauncherFixture(t)
			capLog := logging.NewCapturingLogger()
			f.c.logger = capLog
			sess, fire := appliedLauncherConfig(t, f)
			applied, version := f.c.lastConfigYAML, f.c.lastConfigVersion

			breakPull(t, f.c, sess)
			require.Error(t, f.c.syncConfigNow(context.Background(), "cmd-fault", nil))

			_, removed := capLog.FindWarn(logConfigurationRemoved)
			assert.False(t, removed)
			assert.Equal(t, applied, f.c.lastConfigYAML, "the config stays in force")
			assert.Equal(t, version, f.c.lastConfigVersion)
			f.c.mu.RLock()
			assert.Equal(t, 5*time.Minute, f.c.convergeInterval)
			f.c.mu.RUnlock()
			assert.True(t, f.c.launcherConverge.stillDeclared(placeVersion, false), "the declaration stays in force")

			fire()
			f.waitLauncherConvergence(t)
			f.assertLauncherPlaced(t, placeVersion)
			require.NoError(t, f.c.TriggerConvergence(context.Background()))
			_, ran := capLog.FindInfo("Running convergence against last-received cfg")
			assert.True(t, ran, "a convergence tick applies the config again")
		})
	}
}

// failWith makes the next config pull fail with err, wrapped as the gRPC data
// plane wraps a stream error.
func failWith(err error) func(*testing.T, *TransportClient, *configReturnSession) {
	return func(_ *testing.T, _ *TransportClient, sess *configReturnSession) {
		sess.err = fmt.Errorf("failed to receive config chunk: %w", err)
	}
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
