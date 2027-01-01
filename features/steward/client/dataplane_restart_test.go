// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package client

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/config/signature"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/pkg/cert"
)

// A steward process builds a new client each time it connects after a client was
// disconnected or did not connect. These tests run such clients one after the
// other in one process, on the real gRPC providers.

const restartConfigVersion = "v-restart"

// newRestartController returns a controller that serves a signed configuration, and
// the certificate a client must trust to accept it.
func newRestartController(t *testing.T) (ctl *reportOnlyController, signingPEM string) {
	t.Helper()
	ctl = newReportOnlyController(t)
	signing, err := ctl.mgr.GenerateSigningCertificate(&cert.SigningCertConfig{CommonName: "restart-signer", ValidityDays: 1, KeySize: 2048})
	require.NoError(t, err)
	signer, err := signature.NewSigner(&signature.SignerConfig{PrivateKeyPEM: signing.PrivateKeyPEM, CertificatePEM: signing.CertificatePEM})
	require.NoError(t, err)
	data, err := json.Marshal(buildSignedConfigTransfer(t, signer, buildMinimalSignedConfigBytes(t, signer, reportOnlyStewardID), restartConfigVersion))
	require.NoError(t, err)
	ctl.served.Store(&transportpb.ConfigChunk{Data: data, TotalChunks: 1, Version: restartConfigVersion})
	return ctl, string(signing.CertificatePEM)
}

// newRestartClient builds a client with a full connection to ctl. It is not
// connected yet.
func newRestartClient(t *testing.T, ctl *reportOnlyController, signingPEM string, mutate func(*TransportConfig)) *TransportClient {
	t.Helper()
	cfg := &TransportConfig{
		ControllerURL:   ctl.addr,
		CACertPEM:       string(ctl.caPEM),
		CertManager:     ctl.clientCertManager(t, reportOnlyStewardID),
		CertStoreDir:    t.TempDir(),
		SigningCertPEMs: []string{signingPEM},
		// The test controller sends no tamper state, which would end this wait.
		AdmissionWindow: 100 * time.Millisecond,
		Logger:          newTestLogger(t),
	}
	if mutate != nil {
		mutate(cfg)
	}
	c, err := NewTransportClient(cfg)
	require.NoError(t, err)
	c.SetStewardID(reportOnlyStewardID)
	c.SetTenantID("tenant-restart")
	t.Cleanup(func() { disconnectWithin(t, c) })
	return c
}

func disconnectWithin(t *testing.T, c *TransportClient) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	assert.NoError(t, c.Disconnect(ctx))
}

func requireFetchesConfig(t *testing.T, c *TransportClient) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	transfer, err := c.GetConfiguration(ctx, "")
	require.NoError(t, err)
	assert.Equal(t, restartConfigVersion, transfer.Version)
}

func TestDataPlane_NextClientFetchesItsConfiguration(t *testing.T) {
	ctl, signingPEM := newRestartController(t)

	first := newRestartClient(t, ctl, signingPEM, nil)
	require.NoError(t, first.Connect(t.Context()))
	requireFetchesConfig(t, first)
	require.Equal(t, 2, ctl.ln.ActiveConnections(), "a control and a data connection")

	disconnectWithin(t, first)
	require.Eventually(t, func() bool { return ctl.ln.ActiveConnections() == 0 }, 10*time.Second, 20*time.Millisecond,
		"no connection with the TLS configuration of the disconnected client stays open")

	second := newRestartClient(t, ctl, signingPEM, nil)
	require.NoError(t, second.Connect(t.Context()))
	requireFetchesConfig(t, second)
}

func TestDataPlane_LateDisconnectOfAnOlderClientLeavesTheNewerOneConnected(t *testing.T) {
	ctl, signingPEM := newRestartController(t)

	older := newRestartClient(t, ctl, signingPEM, nil)
	require.NoError(t, older.Connect(t.Context()))
	disconnectWithin(t, older)

	newer := newRestartClient(t, ctl, signingPEM, nil)
	require.NoError(t, newer.Connect(t.Context()))
	requireFetchesConfig(t, newer)

	disconnectWithin(t, older)
	assert.True(t, newer.dataPlane.IsConnected(), "the provider of the newer client still runs")
	requireFetchesConfig(t, newer)
}

func TestDataPlane_FailedConnectLeavesNothingForTheNextClient(t *testing.T) {
	ctl, signingPEM := newRestartController(t)

	// The control connection comes up and the data plane is started: their CA is on
	// disk. The command handler then refuses a policy that needs signed scripts without a CA to check them against.
	issued, err := ctl.mgr.GenerateClientCertificate(&cert.ClientCertConfig{CommonName: reportOnlyStewardID, ClientID: reportOnlyStewardID, ValidityDays: 30})
	require.NoError(t, err)
	tlsDir := t.TempDir()
	for name, pem := range map[string][]byte{"ca.crt": ctl.caPEM, "client.crt": issued.CertificatePEM, "client.key": issued.PrivateKeyPEM} {
		require.NoError(t, os.WriteFile(filepath.Join(tlsDir, name), pem, 0o600))
	}
	failed := newRestartClient(t, ctl, signingPEM, func(cfg *TransportConfig) {
		cfg.CACertPEM, cfg.CertManager, cfg.TLSCertPath = "", nil, tlsDir
		cfg.ScriptSigning = stewardconfig.ScriptSigningConfig{RequireSignedAdhoc: true}
	})
	require.ErrorContains(t, failed.Connect(t.Context()), "failed to setup command handler")
	assert.False(t, failed.dataPlane.IsConnected(), "the failed connect stopped the provider it had started")

	// The failed client is not disconnected first: its caller has only an error.
	next := newRestartClient(t, ctl, signingPEM, nil)
	require.NoError(t, next.Connect(t.Context()))
	requireFetchesConfig(t, next)
}

// A controller can be connected and not answer the log stream, as when its log store
// stalls. The steward opens its next connection only after Disconnect has returned.
func TestDisconnect_ControllerDoesNotAnswerTheLogStream_EndsAndClosesBothConnections(t *testing.T) {
	// It waits beside the other parallel tests of the package.
	t.Parallel()
	limitedTo := func(limit time.Duration) func() (context.Context, context.CancelFunc) {
		return func() (context.Context, context.CancelFunc) { return context.WithTimeout(context.Background(), limit) }
	}
	for name, tc := range map[string]struct {
		ctx    func() (context.Context, context.CancelFunc)
		within time.Duration
	}{
		"limit of the caller":  {limitedTo(5 * time.Second), 10 * time.Second},
		"caller without limit": {func() (context.Context, context.CancelFunc) { return context.WithCancel(context.Background()) }, emitterCloseLimit + 5*time.Second},
		"limit already over":   {limitedTo(0), 10 * time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctl, signingPEM := newRestartController(t)
			ctl.silentLogs.Store(true)
			c := newRestartClient(t, ctl, signingPEM, nil)
			require.NoError(t, c.Connect(t.Context()))
			require.Eventually(t, func() bool { return ctl.silentStreams.Load() == 1 }, 10*time.Second, 5*time.Millisecond)
			requireFetchesConfig(t, c)
			require.Equal(t, 2, ctl.ln.ActiveConnections(), "a control and a data connection")
			require.True(t, c.EnqueueLog(&transportpb.LogEntry{Message: "not acknowledged"}))

			ctx, cancel := tc.ctx()
			defer cancel()
			disconnected := make(chan error, 1)
			go func() { disconnected <- c.Disconnect(ctx) }()
			select {
			case err := <-disconnected:
				require.NoError(t, err)
			case <-time.After(tc.within):
				t.Fatal("Disconnect still waits for the controller")
			}
			assert.Positive(t, c.LogLoss())
			require.Eventually(t, func() bool { return ctl.ln.ActiveConnections() == 0 }, 10*time.Second, 10*time.Millisecond)
		})
	}
}
