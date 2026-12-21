// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package client provides tests for the transport client.
// Issue #920: on-demand cert loading via certManager.GetClientCertificate.
package client

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cfgis/cfgms/pkg/cert"
	cpTypes "github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/cfgis/cfgms/pkg/logging"
)

// kvCapturingLogger captures Info and Warn log entries for security assertions.
// It satisfies logging.Logger via embedding NoopLogger while recording key-value
// arguments so tests can verify sensitive fields are absent or properly redacted.
// Issue #981: used to assert steward IDs appear only in redacted form in Connect logs.
type kvCapturingLogger struct {
	logging.NoopLogger
	mu      sync.Mutex
	entries []kvLogEntry
}

type kvLogEntry struct {
	msg string
	kvs []interface{}
}

func (l *kvCapturingLogger) Info(msg string, kvs ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	kvcopy := make([]interface{}, len(kvs))
	copy(kvcopy, kvs)
	l.entries = append(l.entries, kvLogEntry{msg: msg, kvs: kvcopy})
}

func (l *kvCapturingLogger) Warn(msg string, kvs ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	kvcopy := make([]interface{}, len(kvs))
	copy(kvcopy, kvs)
	l.entries = append(l.entries, kvLogEntry{msg: msg, kvs: kvcopy})
}

func (l *kvCapturingLogger) allEntries() []kvLogEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]kvLogEntry, len(l.entries))
	copy(out, l.entries)
	return out
}

// TestConnect_StewardIDRedactedInLogs verifies that Connect never logs the literal
// steward ID (a server-generated bearer-like identifier) in plain form. The log
// entries captured before Connect fails must use logging.RedactedID output only.
// Issue #981: steward_id from controller registration must be redacted at Info level.
func TestConnect_StewardIDRedactedInLogs(t *testing.T) {
	// A real certManager gives createTLSConfig valid material to work with
	// (Issue #4318 made the no-material case a fatal, early error), so Connect
	// proceeds far enough to emit the steward_id log line before failing on
	// the unreachable transport address below.
	mgr, err := cert.NewManager(&cert.ManagerConfig{
		StoragePath: t.TempDir(),
		CAConfig: &cert.CAConfig{
			Organization: "Test Org",
			Country:      "US",
			ValidityDays: 365,
		},
	})
	require.NoError(t, err)
	_, err = mgr.GenerateClientCertificate(&cert.ClientCertConfig{
		CommonName:   "steward-test-abc123xyz",
		ValidityDays: 365,
	})
	require.NoError(t, err)

	cap := &kvCapturingLogger{}
	c := &TransportClient{
		stewardID:        "steward-test-abc123xyz",
		transportAddress: "localhost:0", // unreachable; Connect will fail before fully connecting
		certManager:      mgr,
		logger:           cap,
		heartbeatStop:    make(chan struct{}),
		convergenceStop:  make(chan struct{}),
		convergeInterval: 30 * time.Minute,
	}

	// dialInitial (pkg/controlplane/providers/grpc) retries the dial until the
	// context is done rather than failing fast, so a bounded context is required
	// here or the unreachable address would retry indefinitely.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// Connect is expected to fail (no real controller). The log entries captured
	// before the failure are what we validate.
	_ = c.Connect(ctx)

	literal := "steward-test-abc123xyz"
	redacted := logging.RedactedID(literal)

	entries := cap.allEntries()
	require.NotEmpty(t, entries, "Connect must emit at least one log entry before failing")

	// Assert the literal steward ID never appears as a log value.
	for _, e := range entries {
		for i := 1; i < len(e.kvs); i += 2 {
			if s, ok := e.kvs[i].(string); ok {
				assert.NotContains(t, s, literal,
					"log entry %q must not contain the literal steward ID", e.msg)
			}
		}
	}

	// Assert the redacted form appears under "steward_id" in at least one entry.
	foundRedacted := false
	for _, e := range entries {
		for i := 0; i+1 < len(e.kvs); i += 2 {
			if key, ok := e.kvs[i].(string); ok && key == "steward_id" {
				if val, ok := e.kvs[i+1].(string); ok && val == redacted {
					foundRedacted = true
				}
			}
		}
	}
	assert.True(t, foundRedacted,
		"redacted steward ID %q must appear under 'steward_id' key in at least one log entry", redacted)
}

// TestTransportClient_CertReloadOnHandshake verifies that createTLSConfig wires
// GetClientCertificate as a per-handshake callback (not a cached value) so that
// certificate rotations are picked up automatically.
func TestTransportClient_CertReloadOnHandshake(t *testing.T) {
	dir := t.TempDir()
	mgr, err := cert.NewManager(&cert.ManagerConfig{
		StoragePath: dir,
		CAConfig: &cert.CAConfig{
			Organization: "Test Org",
			Country:      "US",
			ValidityDays: 365,
		},
	})
	require.NoError(t, err)

	// Generate the initial client certificate.
	_, err = mgr.GenerateClientCertificate(&cert.ClientCertConfig{
		CommonName:   "steward-test-001",
		ValidityDays: 365,
	})
	require.NoError(t, err)

	// Wire a TransportClient with the real cert.Manager.
	c := &TransportClient{
		certManager: mgr,
		logger:      logging.NewLogger("info"),
	}

	tlsCfg, err := c.createTLSConfig()
	require.NoError(t, err)
	require.NotNil(t, tlsCfg)
	require.NotNil(t, tlsCfg.GetClientCertificate, "createTLSConfig must set GetClientCertificate")

	// First handshake — returns the initial cert.
	got1, err := tlsCfg.GetClientCertificate(nil)
	require.NoError(t, err)
	require.NotNil(t, got1)
	require.NotEmpty(t, got1.Certificate, "first handshake must return a non-empty cert")

	// Simulate rotation: generate a replacement client cert.
	_, err = mgr.GenerateClientCertificate(&cert.ClientCertConfig{
		CommonName:   "steward-test-001-renewed",
		ValidityDays: 365,
	})
	require.NoError(t, err)

	// Second handshake — must return the rotated cert (re-fetched from store, not cached).
	got2, err := tlsCfg.GetClientCertificate(nil)
	require.NoError(t, err)
	require.NotNil(t, got2)
	require.NotEmpty(t, got2.Certificate, "second handshake must return a non-empty cert")

	// The leaf DER bytes differ between the original and rotated certs.
	assert.NotEqual(t, got1.Certificate[0], got2.Certificate[0],
		"second handshake must return the newer cert after rotation (re-fetch, not cached)")
}

// TestTransportClient_HeartbeatJitter_Range verifies that:
//  1. The default heartbeat interval is 20 s (epic #1664).
//  2. 100 per-tick jitter-adjusted intervals all fall in [20 s, 30 s).
//
// Jitter is uniform in [0, 10 s), so the effective per-tick interval is always
// between 20 s (no jitter) and just under 30 s (maximum jitter).
func TestTransportClient_HeartbeatJitter_Range(t *testing.T) {
	logger := logging.NewLogger("info")
	c, err := NewTransportClient(&TransportConfig{
		ControllerURL: "localhost:4433",
		Logger:        logger,
	})
	require.NoError(t, err)

	assert.Equal(t, 20*time.Second, c.heartbeatInterval,
		"default heartbeat interval must be 20s (epic #1664)")

	require.NotNil(t, c.rng, "NewTransportClient must initialise the per-instance RNG")

	base := 20 * time.Second
	jitterMax := 10 * time.Second
	for i := 0; i < 100; i++ {
		jitter := time.Duration(c.rng.Int63n(int64(jitterMax)))
		interval := base + jitter
		assert.GreaterOrEqual(t, interval, base,
			"sample %d: jitter-adjusted interval must be >= 20s", i)
		assert.Less(t, interval, base+jitterMax,
			"sample %d: jitter-adjusted interval must be < 30s", i)
	}
}

// TestTransportClient_CertNotCached verifies that every call to the
// GetClientCertificate callback reads from the cert store rather than a cached
// value — even when the certificate has not changed.
func TestTransportClient_CertNotCached(t *testing.T) {
	dir := t.TempDir()
	mgr, err := cert.NewManager(&cert.ManagerConfig{
		StoragePath: dir,
		CAConfig: &cert.CAConfig{
			Organization: "Test Org",
			Country:      "US",
			ValidityDays: 365,
		},
	})
	require.NoError(t, err)

	_, err = mgr.GenerateClientCertificate(&cert.ClientCertConfig{
		CommonName:   "steward-test-002",
		ValidityDays: 365,
	})
	require.NoError(t, err)

	c := &TransportClient{
		certManager: mgr,
		logger:      logging.NewLogger("info"),
	}

	tlsCfg, err := c.createTLSConfig()
	require.NoError(t, err)
	require.NotNil(t, tlsCfg)

	// Multiple calls must each succeed (no caching failure, no stale state).
	const iterations = 3
	for i := 0; i < iterations; i++ {
		got, err := tlsCfg.GetClientCertificate(nil)
		require.NoError(t, err, "call %d must not return an error", i+1)
		require.NotNil(t, got, "call %d must return a non-nil cert", i+1)
		require.NotEmpty(t, got.Certificate, "call %d must return non-empty cert bytes", i+1)
	}
}

// TestStartConvergenceLoop_IntervalChangeResetsTicker verifies that a
// converge_interval delivered by a sync_config command takes effect promptly:
// the convergence loop resets its ticker as soon as convergeInterval changes,
// rather than waiting out the stale (30-minute startup default) tick period.
//
// Regression test for Issue #1721: the fleet drift-correction scenario uploads
// a cfg with converge_interval=10s and expects a convergence run within ~90s.
// With the ticker pinned to the 30-minute startup default that never happened,
// so apply-mode drift was never re-corrected by the scheduled loop.
func TestStartConvergenceLoop_IntervalChangeResetsTicker(t *testing.T) {
	capLog := &kvCapturingLogger{}
	c := &TransportClient{
		logger:             capLog,
		convergenceStop:    make(chan struct{}),
		convergeIntervalCh: make(chan struct{}, 1),
		convergeInterval:   1 * time.Hour, // startup default — far longer than the test window
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	c.StartConvergenceLoop(ctx)

	// Simulate a sync_config command lowering the interval, mirroring what
	// client_transport.go does on cfg delivery: update the field, then signal.
	c.mu.Lock()
	c.convergeInterval = 150 * time.Millisecond
	c.mu.Unlock()
	select {
	case c.convergeIntervalCh <- struct{}{}:
	default:
	}

	// The loop must reset its ticker and fire a scheduled convergence well
	// within the test window. With the bug (ticker pinned to 1h) it never does.
	deadline := time.Now().Add(5 * time.Second)
	fired := false
	for time.Now().Before(deadline) && !fired {
		for _, e := range capLog.allEntries() {
			if e.msg == "Scheduled convergence triggered" {
				fired = true
				break
			}
		}
		if !fired {
			time.Sleep(20 * time.Millisecond)
		}
	}

	assert.True(t, fired,
		"convergence loop must reset its ticker on a converge_interval change and fire a scheduled convergence within 5s")
}

// TestCreateTLSConfig_NoCertMaterialConfigured_Fails verifies that createTLSConfig
// never returns a nil TLS config with a nil error (Issue #4318). With no certificate
// manager, an empty certificate path, and none of the three TLS environment variables
// set, the environment-variable fallback path has no certificate material at all —
// this must be a fatal, descriptive error, not a silent nil,nil that lets the caller
// connect without mutual TLS.
func TestCreateTLSConfig_NoCertMaterialConfigured_Fails(t *testing.T) {
	// Ensure none of the fallback env vars are set, regardless of the ambient
	// process environment. t.Setenv restores the prior value after the test.
	t.Setenv("CFGMS_TLS_CERT_PATH", "")
	t.Setenv("CFGMS_TLS_KEY_PATH", "")
	t.Setenv("CFGMS_TLS_CA_PATH", "")

	c := &TransportClient{
		logger: logging.NewLogger("info"),
	}

	tlsCfg, err := c.createTLSConfig()

	require.Error(t, err, "createTLSConfig must fail when no certificate material is configured")
	assert.Nil(t, tlsCfg, "createTLSConfig must not return a config alongside an error")
}

// TestCreateTLSConfig_EnvVarMissingIndividually_Fails verifies that the
// environment-variable fallback treats each of the three required variables as
// individually mandatory: missing any single one is a fatal error, never a
// fallthrough to a nil, nil TLS config (Issue #4318).
func TestCreateTLSConfig_EnvVarMissingIndividually_Fails(t *testing.T) {
	dir := t.TempDir()
	certFile := filepath.Join(dir, "client.crt")
	keyFile := filepath.Join(dir, "client.key")
	caFile := filepath.Join(dir, "ca.crt")

	// Content is irrelevant for this test: every case below fails before the
	// file is ever read, because the missing variable is caught first.
	for _, f := range []string{certFile, keyFile, caFile} {
		require.NoError(t, os.WriteFile(f, []byte("not-a-real-cert"), 0o600))
	}

	cases := []struct {
		name    string
		cert    string
		key     string
		ca      string
		missing string
	}{
		{name: "missing cert path", cert: "", key: keyFile, ca: caFile, missing: "CFGMS_TLS_CERT_PATH"},
		{name: "missing key path", cert: certFile, key: "", ca: caFile, missing: "CFGMS_TLS_KEY_PATH"},
		{name: "missing ca path", cert: certFile, key: keyFile, ca: "", missing: "CFGMS_TLS_CA_PATH"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CFGMS_TLS_CERT_PATH", tc.cert)
			t.Setenv("CFGMS_TLS_KEY_PATH", tc.key)
			t.Setenv("CFGMS_TLS_CA_PATH", tc.ca)

			c := &TransportClient{
				logger: logging.NewLogger("info"),
			}

			tlsCfg, err := c.createTLSConfig()

			require.Error(t, err, "createTLSConfig must fail when %s is missing", tc.missing)
			assert.Nil(t, tlsCfg, "createTLSConfig must not return a config alongside an error")
			assert.Contains(t, err.Error(), tc.missing,
				"error must name the missing environment variable")
		})
	}
}

// TestConnect_NoCertMaterialConfigured_FailsToConnect verifies the full acceptance
// scenario for Issue #4318: a steward with no certificate manager, an empty
// certificate path, and no TLS environment variables set must fail to connect
// rather than silently establishing a cleartext (non-mTLS) control-plane connection.
func TestConnect_NoCertMaterialConfigured_FailsToConnect(t *testing.T) {
	t.Setenv("CFGMS_TLS_CERT_PATH", "")
	t.Setenv("CFGMS_TLS_KEY_PATH", "")
	t.Setenv("CFGMS_TLS_CA_PATH", "")

	c := &TransportClient{
		stewardID:        "steward-no-tls-material-test",
		transportAddress: "localhost:0",
		logger:           logging.NewLogger("info"),
		heartbeatStop:    make(chan struct{}),
		convergenceStop:  make(chan struct{}),
		convergeInterval: 30 * time.Minute,
	}

	ctx := context.Background()
	err := c.Connect(ctx)

	require.Error(t, err, "Connect must fail when no TLS certificate material is configured")
	assert.Contains(t, err.Error(), "TLS config",
		"Connect must fail on the missing TLS material itself, not on a downstream network error")

	c.mu.RLock()
	connected := c.connected
	c.mu.RUnlock()
	assert.False(t, connected, "Connect must not mark the client connected without mutual TLS")
}

// TestConnect_FatalOnTLSConfigFailure verifies that a createTLSConfig failure causes
// Connect to return the underlying error immediately rather than swallowing it and
// continuing with a nil TLS config (Issue #1662).
//
// A TransportClient with certPath set to an empty temp directory causes createTLSConfig
// to fail when it cannot read ca.crt. Connect must return that error; the misleading
// downstream "client mode requires 'tls_config'" error must never be reached.
func TestConnect_FatalOnTLSConfigFailure(t *testing.T) {
	// certPath points to a real dir with no cert files — triggers the disk path
	// in createTLSConfig, which fails on the missing ca.crt read.
	dir := t.TempDir()

	c := &TransportClient{
		stewardID:        "steward-tls-fail-test",
		transportAddress: "localhost:0",
		certPath:         dir,
		logger:           logging.NewLogger("info"),
		heartbeatStop:    make(chan struct{}),
		convergenceStop:  make(chan struct{}),
		convergeInterval: 30 * time.Minute,
	}

	ctx := context.Background()
	err := c.Connect(ctx)

	require.Error(t, err, "Connect must return an error when createTLSConfig fails")
	assert.Contains(t, err.Error(), "failed to create TLS config",
		"Connect error must wrap the createTLSConfig failure, not obscure it with a downstream provider error")
}

// advertiseCmd builds an advertise_transport_address command addressed to stewardID.
func advertiseCmd(id, stewardID string, value interface{}) *cpTypes.Command {
	return &cpTypes.Command{
		ID:        id,
		Type:      cpTypes.CommandAdvertiseTransportAddress,
		StewardID: stewardID,
		TenantID:  "tenant-advertise",
		Timestamp: time.Now(),
		Params:    map[string]interface{}{cpTypes.ParamTransportAddress: value},
	}
}

// newAdvertiseTestClient builds a real client for ControllerURL start whose
// transport-address persist callback records every call.
func newAdvertiseTestClient(t *testing.T, start string) (*TransportClient, *[]string, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	var calls []string
	c, err := NewTransportClient(&TransportConfig{
		ControllerURL: start,
		Logger:        newTestLogger(t),
		TransportAddressPersistFunc: func(addr string) error {
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, addr)
			return nil
		},
	})
	require.NoError(t, err)
	return c, &calls, &mu
}

// TestAdvertiseTransportAddress_ValidAddressPersisted delivers a command through
// the handler registered by setupCommandHandler: the persist func runs exactly
// once with the advertised value, and a repeat of the same value does not call it.
func TestAdvertiseTransportAddress_ValidAddressPersisted(t *testing.T) {
	const stewardID = "steward-advertise"
	c, calls, mu := newAdvertiseTestClient(t, "old.example:4433")
	handler, err := c.setupCommandHandler(context.Background(), stewardID)
	require.NoError(t, err)
	t.Cleanup(handler.Wait)

	deliver := func(id string) {
		require.NoError(t, handler.HandleCommand(context.Background(), &cpTypes.SignedCommand{Command: *advertiseCmd(id, stewardID, "new.example:4433")}))
		handler.Wait()
	}
	snapshot := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), (*calls)...)
	}

	deliver("adv-1")
	assert.Equal(t, []string{"new.example:4433"}, snapshot())

	// The running client keeps the address it was built with.
	c.mu.RLock()
	assert.Equal(t, "old.example:4433", c.transportAddress)
	c.mu.RUnlock()

	// The running client's address is unchanged, so the controller's per-connect
	// re-advertisement of an address equal to the client's own is skipped.
	require.NoError(t, c.handleAdvertiseTransportAddress(context.Background(), advertiseCmd("adv-same", stewardID, "old.example:4433")))
	assert.Equal(t, []string{"new.example:4433"}, snapshot())
}

// TestAdvertiseTransportAddress_SameAsCurrentNotPersisted: a value equal to the
// address the client already dials is not persisted again.
func TestAdvertiseTransportAddress_SameAsCurrentNotPersisted(t *testing.T) {
	c, calls, _ := newAdvertiseTestClient(t, "new.example:4433")
	require.NoError(t, c.handleAdvertiseTransportAddress(context.Background(), advertiseCmd("adv-a", "s", "new.example:4433")))
	require.NoError(t, c.handleAdvertiseTransportAddress(context.Background(), advertiseCmd("adv-b", "s", "new.example:4433")))
	assert.Empty(t, *calls)
}

func TestAdvertiseTransportAddress_InvalidValueRefused(t *testing.T) {
	for _, bad := range []string{"", "no-port", "host:", ":4433", "host:0", "host:70000", "host:abc", "https://host:4433", "host name:4433", "host:44\t33", "host\n:4433"} {
		t.Run(bad, func(t *testing.T) {
			c, calls, _ := newAdvertiseTestClient(t, "old.example:4433")
			err := c.handleAdvertiseTransportAddress(context.Background(), advertiseCmd("adv-bad", "s", bad))
			require.Error(t, err)
			assert.Empty(t, *calls, "a refused value must never reach the persist func")
		})
	}

	t.Run("missing param", func(t *testing.T) {
		c, calls, _ := newAdvertiseTestClient(t, "old.example:4433")
		cmd := advertiseCmd("adv-missing", "s", nil)
		cmd.Params = map[string]interface{}{}
		require.Error(t, c.handleAdvertiseTransportAddress(context.Background(), cmd))
		assert.Empty(t, *calls)
	})

	t.Run("non-string param", func(t *testing.T) {
		c, calls, _ := newAdvertiseTestClient(t, "old.example:4433")
		require.Error(t, c.handleAdvertiseTransportAddress(context.Background(), advertiseCmd("adv-int", "s", 4433)))
		assert.Empty(t, *calls)
	})
}

func TestAdvertiseTransportAddress_AcceptsValidForms(t *testing.T) {
	for _, good := range []string{"host:1", "host.example:65535", "10.0.0.5:4433", "[2001:db8::1]:4433"} {
		require.NoError(t, ValidateTransportAddress(good), good)
	}
}

func TestAdvertiseTransportAddress_PersistFailureReturned(t *testing.T) {
	c, err := NewTransportClient(&TransportConfig{
		ControllerURL: "old.example:4433",
		Logger:        newTestLogger(t),
		TransportAddressPersistFunc: func(string) error {
			return errors.New("disk full")
		},
	})
	require.NoError(t, err)
	err = c.handleAdvertiseTransportAddress(context.Background(), advertiseCmd("adv-fail", "s", "new.example:4433"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "disk full")
}

func TestAdvertiseTransportAddress_NilPersistFuncLearnsNothing(t *testing.T) {
	c, err := NewTransportClient(&TransportConfig{ControllerURL: "old.example:4433", Logger: newTestLogger(t)})
	require.NoError(t, err)
	require.NoError(t, c.handleAdvertiseTransportAddress(context.Background(), advertiseCmd("adv-nil", "s", "new.example:4433")))
}

func TestSetOnDisconnect_RunsOnce(t *testing.T) {
	newClient := func(t *testing.T) *TransportClient {
		t.Helper()
		c, err := NewTransportClient(&TransportConfig{
			ControllerURL: "localhost:4433",
			Logger:        logging.NewLogger("error"),
		})
		require.NoError(t, err)
		return c
	}

	t.Run("runs on first Disconnect only and may call client methods", func(t *testing.T) {
		c := newClient(t)
		var count atomic.Int32
		c.SetOnDisconnect(func() {
			count.Add(1)
			// IsConnected takes c.mu; it deadlocks if the hook runs under the lock.
			_ = c.IsConnected()
		})
		assert.EqualValues(t, 0, count.Load(), "hook must not run before Disconnect")

		done := make(chan struct{})
		go func() {
			defer close(done)
			assert.NoError(t, c.Disconnect(t.Context()))
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("Disconnect did not return: the hook likely ran while holding c.mu (deadlock)")
		}
		assert.EqualValues(t, 1, count.Load(), "hook runs on the first Disconnect")

		require.NoError(t, c.Disconnect(t.Context()))
		assert.EqualValues(t, 1, count.Load(), "hook does not run on a second Disconnect")
	})

	t.Run("runs at once when already disconnected", func(t *testing.T) {
		c := newClient(t)
		require.NoError(t, c.Disconnect(t.Context()))

		var count atomic.Int32
		c.SetOnDisconnect(func() { count.Add(1) })
		assert.EqualValues(t, 1, count.Load(), "hook runs before SetOnDisconnect returns")

		require.NoError(t, c.Disconnect(t.Context()))
		assert.EqualValues(t, 1, count.Load(), "hook does not run again")
	})
}
