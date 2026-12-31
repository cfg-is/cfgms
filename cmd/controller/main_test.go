// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/cfgis/cfgms/cmd/controller/service"
	"github.com/cfgis/cfgms/features/controller/config"
	"github.com/cfgis/cfgms/features/controller/server"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	_ "github.com/cfgis/cfgms/pkg/secrets/providers/sops"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// isElevated returns true if the test process has elevated privileges,
// using the platform-specific check from the service package.
func isElevated() bool {
	return service.New("").IsElevated()
}

func TestBuildRootCommand(t *testing.T) {
	cmd := buildRootCommand()
	require.NotNil(t, cmd)
	assert.Equal(t, "cfgms-controller", cmd.Use)

	// Verify subcommands are registered.
	names := make([]string, 0, len(cmd.Commands()))
	for _, sub := range cmd.Commands() {
		names = append(names, sub.Name())
	}
	assert.Contains(t, names, "install")
	assert.Contains(t, names, "uninstall")
	assert.Contains(t, names, "status")
	assert.Contains(t, names, "bootstrap-admin")
}

func TestBuildRootCommandFlags(t *testing.T) {
	cmd := buildRootCommand()

	for _, name := range []string{"config", "init", "listen-api-addr", "listen-transport-addr", "listen-metrics-addr"} {
		flag := cmd.Flags().Lookup(name)
		assert.NotNil(t, flag, "expected flag %q to be registered", name)
	}
}

func TestApplyListenOverrides(t *testing.T) {
	t.Run("empty strings leave config untouched", func(t *testing.T) {
		cfg := config.DefaultConfig()
		originalAPI := cfg.ListenAddr
		originalTransport := cfg.Transport.ListenAddr

		applyListenOverrides(cfg, "", "", "")

		assert.Equal(t, originalAPI, cfg.ListenAddr, "API addr should not change when override is empty")
		assert.Equal(t, originalTransport, cfg.Transport.ListenAddr, "transport addr should not change when override is empty")
	})

	t.Run("non-empty override replaces config value", func(t *testing.T) {
		cfg := config.DefaultConfig()

		applyListenOverrides(cfg, "127.0.0.1:9081", "0.0.0.0:4434", "")

		assert.Equal(t, "127.0.0.1:9081", cfg.ListenAddr)
		assert.Equal(t, "0.0.0.0:4434", cfg.Transport.ListenAddr)
	})

	t.Run("partial override leaves the other addr alone", func(t *testing.T) {
		cfg := config.DefaultConfig()
		originalTransport := cfg.Transport.ListenAddr

		applyListenOverrides(cfg, ":9081", "", "")

		assert.Equal(t, ":9081", cfg.ListenAddr)
		assert.Equal(t, originalTransport, cfg.Transport.ListenAddr)
	})

	t.Run("non-empty metrics override replaces config value", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.MetricsListenAddr = "127.0.0.1:9100"

		applyListenOverrides(cfg, "", "", "127.0.0.1:9101")

		assert.Equal(t, "127.0.0.1:9101", cfg.MetricsListenAddr)
	})

	t.Run("empty metrics override leaves metrics addr unchanged", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.MetricsListenAddr = "127.0.0.1:9100"

		applyListenOverrides(cfg, "127.0.0.1:9081", "", "")

		assert.Equal(t, "127.0.0.1:9100", cfg.MetricsListenAddr)
	})

	t.Run("port-only transport override keeps the configured host", func(t *testing.T) {
		t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "")
		for _, tc := range []struct{ configured, override, want string }{
			{"192.168.1.10:4433", ":4434", "192.168.1.10:4434"},
			{"[2001:db8::20]:4433", ":4434", "[2001:db8::20]:4434"},
			{"ctrl.example:4433", ":4434", "ctrl.example:4434"},
			{"192.168.1.10:4433", "192.168.1.11:4434", "192.168.1.11:4434"},
		} {
			cfg := config.DefaultConfig()
			cfg.Transport.ListenAddr = tc.configured
			applyListenOverrides(cfg, "", tc.override, "")
			assert.Equal(t, tc.want, cfg.Transport.ListenAddr)

			advertised, err := cfg.Transport.ResolveAdvertisedAddress()
			require.NoError(t, err, "a side-port candidate of a controller with a specific bind needs no external address")
			assert.Equal(t, tc.want, advertised)
		}
	})

	t.Run("port-only transport override of a wildcard stays a wildcard", func(t *testing.T) {
		t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "")
		for configured, want := range map[string]string{
			"0.0.0.0:4433": "0.0.0.0:4434",
			"[::]:4433":    "[::]:4434",
			":4433":        ":4434",
			"":             ":4434",
		} {
			cfg := config.DefaultConfig()
			cfg.Transport.ListenAddr = configured
			applyListenOverrides(cfg, "", ":4434", "")
			assert.Equal(t, want, cfg.Transport.ListenAddr)
			_, err := cfg.Transport.ResolveAdvertisedAddress()
			assert.ErrorContains(t, err, "no external address is configured")
		}
	})

	t.Run("wildcard transport override replaces a specific host", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Transport.ListenAddr = "192.168.1.10:4433"
		applyListenOverrides(cfg, "", "0.0.0.0:4434", "")
		assert.Equal(t, "0.0.0.0:4434", cfg.Transport.ListenAddr)
	})

	t.Run("nil Transport struct is materialised on override", func(t *testing.T) {
		// A config loaded from a YAML file that omits the transport section
		// has cfg.Transport == nil; applying the override must not panic and
		// must produce a populated TransportConfig with just the listen addr.
		cfg := &config.Config{}

		applyListenOverrides(cfg, "", "0.0.0.0:4434", "")

		require.NotNil(t, cfg.Transport, "Transport must be allocated when an override is supplied")
		assert.Equal(t, "0.0.0.0:4434", cfg.Transport.ListenAddr)
	})
}

func TestRunInstallRequiresConfig(t *testing.T) {
	err := runInstall("")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--config is required")
}

func TestRunInstallRequiresElevation(t *testing.T) {
	if isElevated() {
		t.Skip("test requires non-elevated process — running as root")
	}
	err := runInstall("/etc/cfgms/controller.cfg")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "elevated privileges")
}

func TestRunUninstallRequiresElevation(t *testing.T) {
	if isElevated() {
		t.Skip("test requires non-elevated process — running as root")
	}
	err := runUninstall(false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "elevated privileges")
}

func TestRunStatusNotInstalled(t *testing.T) {
	// status should succeed even when the service is not installed.
	err := runStatus()
	assert.NoError(t, err)
}

func TestInstallCommandFlagRequired(t *testing.T) {
	cmd := buildInstallCommand()
	// Verify --config flag exists.
	flag := cmd.Flags().Lookup("config")
	require.NotNil(t, flag, "install command must have --config flag")

	// Verify it is marked required: executing without --config returns an error.
	cmd.SetArgs([]string{})
	err := cmd.Execute()
	require.Error(t, err, "install command should fail when --config is not provided")
}

func TestUninstallCommandHasPurgeFlag(t *testing.T) {
	cmd := buildUninstallCommand()
	flag := cmd.Flags().Lookup("purge")
	require.NotNil(t, flag, "uninstall command must have --purge flag")
	assert.Equal(t, "false", flag.DefValue)
}

// TestRunControllerNoDebugPrints asserts that no "[DEBUG] main.go:" lines exist
// in the main.go source file, preventing debug scaffolding from being re-introduced.
func TestRunControllerNoDebugPrints(t *testing.T) {
	src, err := os.ReadFile("main.go")
	require.NoError(t, err, "should be able to read main.go source")
	assert.NotContains(t, string(src), "[DEBUG] main.go:",
		"main.go must not contain debug fmt.Printf lines with [DEBUG] main.go: prefix")
}

// TestRunControllerNoDebugOutput verifies that runController does not write any
// [DEBUG] text to stdout. runController fails fast on a missing config path,
// which is sufficient to cover the early-path debug prints that were removed.
func TestRunControllerNoDebugOutput(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)

	old := os.Stdout
	os.Stdout = w

	// Fails immediately at config load — no server is started.
	err = runController("/nonexistent/config/path/does-not-exist", false, "", "", "")
	require.Error(t, err, "runController must fail when config path does not exist")

	require.NoError(t, w.Close())
	os.Stdout = old

	var buf bytes.Buffer
	_, err = io.Copy(&buf, r)
	require.NoError(t, err)

	assert.NotContains(t, buf.String(), "[DEBUG]",
		"runController must not write [DEBUG] output to stdout")
}

// TestGetLogProviderConfig_SecretsResolution verifies that getLogProviderConfig
// loads all 6 TimescaleDB fields from a real SOPS-backed SecretStore in t.TempDir().
// Keys follow the controller/logging-timescale-<field> convention required by the
// SOPS store (tenant/leaf where the leaf must not contain '/').
func TestGetLogProviderConfig_SecretsResolution(t *testing.T) {
	store := newTestSecretStore(t)
	ctx := context.Background()

	// Store each field under its production key: controller/logging-timescale-<field>
	// ssl_mode uses a hyphen: logging-timescale-ssl-mode
	fieldSecrets := map[string]string{
		"logging-timescale-password": "s3cr3t",
		"logging-timescale-host":     "timescale.example.com",
		"logging-timescale-port":     "5432",
		"logging-timescale-database": "cfgms_logs",
		"logging-timescale-username": "cfgms_user",
		"logging-timescale-ssl-mode": "require",
	}
	for leaf, value := range fieldSecrets {
		err := store.StoreSecret(ctx, &secretsif.SecretRequest{
			Key:       leaf,
			TenantID:  "controller",
			Value:     value,
			CreatedBy: "test",
		})
		require.NoError(t, err, "pre-populating secret %q", leaf)
	}

	cfg := &config.Config{
		Logging: &config.LoggingConfig{Provider: "timescale"},
	}
	result, err := getLogProviderConfig(cfg, store)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "s3cr3t", result["password"])
	assert.Equal(t, "timescale.example.com", result["host"])
	assert.Equal(t, "5432", result["port"])
	assert.Equal(t, "cfgms_logs", result["database"])
	assert.Equal(t, "cfgms_user", result["username"])
	assert.Equal(t, "require", result["ssl_mode"])
}

// TestGetLogProviderConfig_FailsWithoutPassword verifies that getLogProviderConfig
// returns a clear startup error naming the missing secret key when the password
// secret is absent from the store.
func TestGetLogProviderConfig_FailsWithoutPassword(t *testing.T) {
	store := newTestSecretStore(t) // empty store — no secrets pre-populated

	cfg := &config.Config{
		Logging: &config.LoggingConfig{Provider: "timescale"},
	}
	_, err := getLogProviderConfig(cfg, store)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "controller/logging-timescale-password")
	assert.Contains(t, err.Error(), "not found")
}

// newTestSecretStore creates a real SOPS-backed SecretStore rooted in t.TempDir().
func newTestSecretStore(t *testing.T) secretsif.SecretStore {
	t.Helper()
	base := t.TempDir()
	dir := filepath.Join(base, "data")
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	keyPath := filepath.Join(base, "secrets.key")
	require.NoError(t, os.WriteFile(keyPath, []byte(base64.StdEncoding.EncodeToString(key)), 0o600))
	store, err := secretsif.CreateSecretStoreFromConfig("sops", map[string]interface{}{
		"storage_provider": "flatfile",
		"storage_config":   map[string]interface{}{"root": dir},
		"cache_enabled":    false,
		"key_file":         keyPath,
	})
	require.NoError(t, err, "creating test secret store")
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// TestBuildLoggingConfigFieldsComplete asserts that buildLoggingConfig populates
// all required fields for a config with LogLevel = "debug" and no timescale provider.
func TestBuildLoggingConfigFieldsComplete(t *testing.T) {
	cfg := &config.Config{
		LogLevel: "debug",
	}
	lc, err := buildLoggingConfig(cfg, nil, "test")
	require.NoError(t, err)
	require.NotNil(t, lc)

	assert.Equal(t, "DEBUG", lc.Level, "Level must be uppercased from cfg.LogLevel")
	assert.True(t, lc.TenantIsolation, "TenantIsolation must be true")
	assert.True(t, lc.EnableCorrelation, "EnableCorrelation must be true")
	assert.True(t, lc.EnableTracing, "EnableTracing must be true")
	assert.True(t, lc.AsyncWrites, "AsyncWrites must be true")
	assert.Equal(t, 100, lc.BatchSize, "BatchSize must be 100")
	assert.Equal(t, 5*time.Second, lc.FlushInterval, "FlushInterval must be 5s")
	assert.Equal(t, 90, lc.RetentionDays, "RetentionDays must be 90")
	assert.Equal(t, "test", lc.Component, "Component must match argument")
}

// TestRunInstallLoggingConfigMatchesRunController asserts that buildLoggingConfig
// produces equivalent field values for install and main paths given identical config.
func TestRunInstallLoggingConfigMatchesRunController(t *testing.T) {
	cfg := &config.Config{
		LogLevel: "info",
	}

	mainCfg, err := buildLoggingConfig(cfg, nil, "main")
	require.NoError(t, err)

	installCfg, err := buildLoggingConfig(cfg, nil, "install")
	require.NoError(t, err)

	assert.Equal(t, mainCfg.Level, installCfg.Level)
	assert.Equal(t, mainCfg.TenantIsolation, installCfg.TenantIsolation)
	assert.Equal(t, mainCfg.EnableCorrelation, installCfg.EnableCorrelation)
	assert.Equal(t, mainCfg.EnableTracing, installCfg.EnableTracing)
	assert.Equal(t, mainCfg.AsyncWrites, installCfg.AsyncWrites)
	assert.Equal(t, mainCfg.BatchSize, installCfg.BatchSize)
	assert.Equal(t, mainCfg.FlushInterval, installCfg.FlushInterval)
	assert.Equal(t, mainCfg.RetentionDays, installCfg.RetentionDays)
}

// TestResolveInstallCAPathNilCertificateErrors asserts that resolveInstallCAPath
// returns a clear error when cfg.Certificate is nil and initialization is needed.
func TestResolveInstallCAPathNilCertificateErrors(t *testing.T) {
	cfg := &config.Config{}
	_, err := resolveInstallCAPath(cfg, "/etc/cfgms/controller.cfg")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "certificate configuration is required for initialization")
	assert.Contains(t, err.Error(), "/etc/cfgms/controller.cfg")
}

// TestResolveInstallCAPathWithCertificate asserts that resolveInstallCAPath
// returns the CA path without error when cfg.Certificate is set.
func TestResolveInstallCAPathWithCertificate(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{
		Certificate: &config.CertificateConfig{
			CAPath: dir,
		},
	}
	caPath, err := resolveInstallCAPath(cfg, "/etc/cfgms/controller.cfg")
	require.NoError(t, err)
	assert.Equal(t, dir, caPath)
}

// fakeServer is a test double for the controllerServer interface defined in
// main.go. It does NOT mock any CFGMS business-logic component; it models
// the OS-process lifecycle boundary (Start/Stop) with controllable return
// values so that runControllerServer's goroutine-supervision logic can be
// tested without requiring a full TLS+storage+gRPC stack.
type fakeServer struct {
	startErr   error
	stopErr    error
	startBlock chan struct{} // nil means return immediately
	startDone  chan struct{} // closed when Start() returns
	stopCalled chan struct{}
}

func newFakeServer(startErr error, block bool) *fakeServer {
	f := &fakeServer{
		startErr:   startErr,
		startDone:  make(chan struct{}),
		stopCalled: make(chan struct{}, 1),
	}
	if block {
		f.startBlock = make(chan struct{})
	}
	return f
}

func (f *fakeServer) Start() error {
	defer close(f.startDone)
	if f.startBlock != nil {
		<-f.startBlock
	}
	return f.startErr
}

func (f *fakeServer) Stop() error {
	f.stopCalled <- struct{}{}
	return f.stopErr
}

// TestRunControllerStartFailureCallsStop verifies that when Start() returns an
// error, runControllerServer calls Stop() and returns a wrapped non-nil error.
func TestRunControllerStartFailureCallsStop(t *testing.T) {
	srv := newFakeServer(fmt.Errorf("boom"), false)
	sigChan := make(chan os.Signal, 1)

	err := runControllerServer(srv, sigChan)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "boom")
	assert.Len(t, srv.stopCalled, 1, "Stop() must be called exactly once on Start() error")
}

// TestRunControllerServerIgnoresNilStart is the regression test for PR #815:
// when Start() returns nil (non-blocking success), runControllerServer must NOT
// return — it must keep waiting for sigChan. We verify this by confirming the
// function is still blocked after a short delay, then unblock it via sigChan.
func TestRunControllerServerIgnoresNilStart(t *testing.T) {
	srv := newFakeServer(nil, false) // Start() returns nil immediately
	sigChan := make(chan os.Signal, 1)

	done := make(chan error, 1)
	go func() {
		done <- runControllerServer(srv, sigChan)
	}()

	// Confirm runControllerServer has NOT returned ~50 ms after Start() returned nil.
	select {
	case got := <-done:
		t.Fatalf("runControllerServer returned early (runErr=%v) — nil Start() must not unblock it", got)
	case <-time.After(50 * time.Millisecond):
		// Still blocked — correct behaviour.
	}

	// Now send a signal to trigger clean shutdown.
	sigChan <- os.Interrupt

	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("runControllerServer did not unblock after signal")
	}
	assert.Len(t, srv.stopCalled, 1, "Stop() must be called exactly once")
}

// TestRunControllerSignalPath verifies that a signal on sigChan causes
// runControllerServer to call Stop() and return nil.
func TestRunControllerSignalPath(t *testing.T) {
	srv := newFakeServer(nil, true) // Start() blocks until Stop path closes startBlock
	sigChan := make(chan os.Signal, 1)

	done := make(chan error, 1)
	go func() {
		done <- runControllerServer(srv, sigChan)
	}()

	// Unblock Start() so it can return nil; then wait for the goroutine to
	// actually return before sending the signal — no sleep needed.
	close(srv.startBlock)
	select {
	case <-srv.startDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Start() goroutine did not return within timeout")
	}

	sigChan <- syscall.SIGTERM

	select {
	case err := <-done:
		assert.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("runControllerServer did not return after signal")
	}
	assert.Len(t, srv.stopCalled, 1, "Stop() must be called exactly once")
}

func TestRunBootstrapAdmin_RequiresOneOperation(t *testing.T) {
	err := runBootstrapAdmin("", "", "", false, "", false, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--name, --regenerate, --revoke, or --list is required")
}

func TestRunBootstrapAdmin_RejectsMultipleOperations(t *testing.T) {
	err := runBootstrapAdmin("", "alice", "", false, "some-serial", false, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "only one of")
}

func TestRunBootstrapAdmin_RequiresOutputWithName(t *testing.T) {
	err := runBootstrapAdmin("", "alice", "", false, "", false, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--output is required with --name")
}

// TestRunBootstrapAdmin_RootScopedRequiresName is a REQUIRED regression check for the
// bootstrap-admin --root-scoped opt-in (ADR-025 Amendment 1 A1.3, PR #3215): the flag
// only makes sense alongside --name (a named operator bundle), never alone or paired
// with --regenerate/--revoke/--list.
func TestRunBootstrapAdmin_RootScopedRequiresName(t *testing.T) {
	// regenerate=true selects a valid single operation so the check under test
	// (--root-scoped only valid with --name) is reached rather than short-circuited by
	// the "exactly one operation" gate.
	err := runBootstrapAdmin("", "", "", true, "", false, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--root-scoped is only valid with --name")
}

func TestRunBootstrapAdminList_RequiresCertPath(t *testing.T) {
	// A config with no cert path must return an error rather than panic.
	err := runBootstrapAdminList(&config.Config{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "certificate path not configured")
}

// --- Issue #3713: WebAuthn relying-party startup wiring ---

// TestBuildWebAuthnRelyingParty_UnsetConfigReturnsNil is a REQUIRED test (Issue #3713
// AC): an unset relying-party configuration must produce no relying party and no
// error — never a local-development fallback identifier.
func TestBuildWebAuthnRelyingParty_UnsetConfigReturnsNil(t *testing.T) {
	wa, err := buildWebAuthnRelyingParty(&config.Config{})
	require.NoError(t, err)
	assert.Nil(t, wa)
}

// TestBuildWebAuthnRelyingParty_ProductionConfig is a REQUIRED test (Issue #3713 AC):
// a representative production configuration (real identifier, HTTPS origin) must
// build a relying party with no error.
func TestBuildWebAuthnRelyingParty_ProductionConfig(t *testing.T) {
	cfg := &config.Config{
		WebAuthn: &config.WebAuthnConfig{
			RPID:          "cfgms.example.com",
			RPDisplayName: "CFGMS Controller",
			RPOrigins:     []string{"https://cfgms.example.com"},
		},
	}
	wa, err := buildWebAuthnRelyingParty(cfg)
	require.NoError(t, err)
	require.NotNil(t, wa)
	assert.Equal(t, "cfgms.example.com", wa.Config.RPID)
}

// TestBuildWebAuthnRelyingParty_DefaultsDisplayNameToRPID verifies that an empty
// rp_display_name falls back to rp_id rather than an empty string.
func TestBuildWebAuthnRelyingParty_DefaultsDisplayNameToRPID(t *testing.T) {
	cfg := &config.Config{
		WebAuthn: &config.WebAuthnConfig{
			RPID:      "cfgms.example.com",
			RPOrigins: []string{"https://cfgms.example.com"},
		},
	}
	wa, err := buildWebAuthnRelyingParty(cfg)
	require.NoError(t, err)
	require.NotNil(t, wa)
	assert.Equal(t, "cfgms.example.com", wa.Config.RPDisplayName)
}

// TestBuildWebAuthnRelyingParty_InvalidConfigReturnsError verifies the wiring
// function surfaces the constructor's validation error rather than swallowing it.
// config.LoadWithPath's ValidateWebAuthn is the primary gate; this is defense in
// depth for any caller that bypasses it.
func TestBuildWebAuthnRelyingParty_InvalidConfigReturnsError(t *testing.T) {
	cfg := &config.Config{
		WebAuthn: &config.WebAuthnConfig{
			RPID:      "cfgms.example.com",
			RPOrigins: []string{"http://cfgms.example.com"},
		},
	}
	wa, err := buildWebAuthnRelyingParty(cfg)
	require.Error(t, err)
	assert.Nil(t, wa)
	assert.Contains(t, err.Error(), "must use https")
}

// newTestControllerServerConfig returns a representative controller configuration
// suitable for server.New: certificate management disabled and flatfile storage
// rooted in a fresh t.TempDir(), matching the pattern used throughout
// features/controller/server's own server.New tests.
func newTestControllerServerConfig(t *testing.T, webAuthn *config.WebAuthnConfig) *config.Config {
	t.Helper()
	tempDir := t.TempDir()

	keyPath := filepath.Join(tempDir, "secrets.key")
	require.NoError(t, os.WriteFile(keyPath, make([]byte, 32), 0600))
	t.Setenv("CFGMS_SECRETS_KEY_FILE", keyPath)
	t.Setenv("CFGMS_SECRETS_REPO_PATH", filepath.Join(tempDir, "secrets"))
	t.Setenv("CFGMS_ALLOW_EPHEMERAL_SECRETS", "true")

	return &config.Config{
		ListenAddr:  "127.0.0.1:0",
		ExternalURL: "https://cfgms.example.com",
		DataDir:     filepath.Join(tempDir, "data"),
		Certificate: &config.CertificateConfig{EnableCertManagement: false},
		Storage: &config.StorageConfig{
			Provider:     "flatfile",
			FlatfileRoot: filepath.Join(tempDir, "flatfile"),
			SQLitePath:   filepath.Join(tempDir, "cfgms.db"),
		},
		Transport: &config.TransportConfig{
			ListenAddr:      "0.0.0.0:4433",
			ExternalAddress: "cfgms.example.com",
		},
		WebAuthn: webAuthn,
	}
}

// TestRunController_WebAuthnWiring_AnswersPasskeyLoginBegin is a REQUIRED test
// (Issue #3713 AC): a controller built from a representative production
// configuration — using the same buildWebAuthnRelyingParty + SetWebAuthn call shape
// runController performs at startup — must answer the passkey login begin endpoint
// with something other than 503 WEBAUTHN_NOT_CONFIGURED.
func TestRunController_WebAuthnWiring_AnswersPasskeyLoginBegin(t *testing.T) {
	cfg := newTestControllerServerConfig(t, &config.WebAuthnConfig{
		RPID:          "cfgms.example.com",
		RPDisplayName: "CFGMS Controller",
		RPOrigins:     []string{"https://cfgms.example.com"},
	})

	srv, err := server.New(cfg, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Stop() })

	wa, err := buildWebAuthnRelyingParty(cfg)
	require.NoError(t, err)
	require.NotNil(t, wa)
	srv.GetAPIServer().SetWebAuthn(wa)

	router := srv.GetAPIServer().GetRouter()

	// Pre-session CSRF (double-submit) is required by the begin handler regardless
	// of WebAuthn wiring; obtain a real token via GET /csrf.
	csrfReq := httptest.NewRequest(http.MethodGet, "/api/v1/web/csrf", nil)
	csrfRec := httptest.NewRecorder()
	router.ServeHTTP(csrfRec, csrfReq)
	require.Equal(t, http.StatusOK, csrfRec.Code)

	var csrfToken string
	for _, c := range csrfRec.Result().Cookies() {
		if c.Name == "__Host-cfgms_csrf_pre" {
			csrfToken = c.Value
		}
	}
	require.NotEmpty(t, csrfToken, "GET /csrf must set the cfgms_csrf_pre cookie")

	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/begin", nil)
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(&http.Cookie{Name: "__Host-cfgms_csrf_pre", Value: csrfToken})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	assert.NotEqual(t, http.StatusServiceUnavailable, rec.Code,
		"a controller wired from a representative production config must not answer "+
			"the passkey login begin endpoint with 503; body: %s", rec.Body.String())
}

// TestRunController_WebAuthnWiring_UnsetConfigLeaves503 is a REQUIRED test (Issue
// #3713 AC): a controller built with no webauthn configuration must leave the
// passkey login begin endpoint answering 503, exactly as before this wiring existed.
func TestRunController_WebAuthnWiring_UnsetConfigLeaves503(t *testing.T) {
	cfg := newTestControllerServerConfig(t, nil)

	srv, err := server.New(cfg, logging.NewNoopLogger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = srv.Stop() })

	wa, err := buildWebAuthnRelyingParty(cfg)
	require.NoError(t, err)
	assert.Nil(t, wa, "unset webauthn config must not produce a relying party")
	// runController only calls SetWebAuthn when wa != nil — mirror that here rather
	// than calling SetWebAuthn(nil), which is also the default zero value.

	router := srv.GetAPIServer().GetRouter()

	csrfReq := httptest.NewRequest(http.MethodGet, "/api/v1/web/csrf", nil)
	csrfRec := httptest.NewRecorder()
	router.ServeHTTP(csrfRec, csrfReq)
	require.Equal(t, http.StatusOK, csrfRec.Code)

	var csrfToken string
	for _, c := range csrfRec.Result().Cookies() {
		if c.Name == "__Host-cfgms_csrf_pre" {
			csrfToken = c.Value
		}
	}
	require.NotEmpty(t, csrfToken)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/web/passkey/login/begin", nil)
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(&http.Cookie{Name: "__Host-cfgms_csrf_pre", Value: csrfToken})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusServiceUnavailable, rec.Code,
		"an unset webauthn config must leave the passkey login begin endpoint at 503; body: %s", rec.Body.String())
}

// TestRejectRemovedGitStorage verifies the startup guard rejects the removed git
// storage provider without pointing at a migration command, and accepts every
// other configuration.
func TestRejectRemovedGitStorage(t *testing.T) {
	err := rejectRemovedGitStorage(&config.Config{Storage: &config.StorageConfig{Provider: "git"}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "has been removed")
	assert.NotContains(t, err.Error(), "migrate")

	assert.NoError(t, rejectRemovedGitStorage(nil), "nil config")
	assert.NoError(t, rejectRemovedGitStorage(&config.Config{}), "nil storage")
	for _, provider := range []string{"flatfile", "sqlite", "database", ""} {
		assert.NoError(t, rejectRemovedGitStorage(&config.Config{Storage: &config.StorageConfig{Provider: provider}}), "provider %q", provider)
	}
}

// --- Issue #6140: software-authenticator tenant list wiring ---

// TestConfigureWebAuthn_SoftwareAuthenticatorTenantsReachAPIServer is a REQUIRED test
// (Issue #6140 AC): webauthn.allow_software_authenticators.tenants from
// controller.cfg reaches the API server, exact-match, and the default is empty
// whether or not a relying party is configured.
func TestConfigureWebAuthn_SoftwareAuthenticatorTenantsReachAPIServer(t *testing.T) {
	newAPIServer := func(t *testing.T, webAuthn *config.WebAuthnConfig) (*config.Config, *server.Server) {
		t.Helper()
		cfg := newTestControllerServerConfig(t, webAuthn)
		srv, err := server.New(cfg, logging.NewNoopLogger())
		require.NoError(t, err)
		t.Cleanup(func() { _ = srv.Stop() })
		return cfg, srv
	}

	t.Run("listed tenants reach the server", func(t *testing.T) {
		cfg, srv := newAPIServer(t, &config.WebAuthnConfig{
			RPID:      "cfgms.example.com",
			RPOrigins: []string{"https://cfgms.example.com"},
			AllowSoftwareAuthenticators: &config.AllowSoftwareAuthenticatorsConfig{
				Tenants: []string{"msp-a"},
			},
		})
		require.NoError(t, configureWebAuthn(srv.GetAPIServer(), cfg))
		assert.True(t, srv.GetAPIServer().SoftwareAuthenticatorTenantListed("msp-a"))
		assert.False(t, srv.GetAPIServer().SoftwareAuthenticatorTenantListed("client-1"), "a listed tenant does not cover its children")
	})

	t.Run("default is empty", func(t *testing.T) {
		cfg, srv := newAPIServer(t, &config.WebAuthnConfig{
			RPID:      "cfgms.example.com",
			RPOrigins: []string{"https://cfgms.example.com"},
		})
		require.NoError(t, configureWebAuthn(srv.GetAPIServer(), cfg))
		assert.False(t, srv.GetAPIServer().SoftwareAuthenticatorTenantListed("msp-a"))
	})

	t.Run("list applies without a relying party", func(t *testing.T) {
		cfg, srv := newAPIServer(t, &config.WebAuthnConfig{
			AllowSoftwareAuthenticators: &config.AllowSoftwareAuthenticatorsConfig{Tenants: []string{"msp-a"}},
		})
		require.NoError(t, configureWebAuthn(srv.GetAPIServer(), cfg))
		assert.True(t, srv.GetAPIServer().SoftwareAuthenticatorTenantListed("msp-a"))
	})

	t.Run("an invalid relying party is an error", func(t *testing.T) {
		cfg, srv := newAPIServer(t, nil)
		cfg.WebAuthn = &config.WebAuthnConfig{RPID: "cfgms.example.com"}
		assert.Error(t, configureWebAuthn(srv.GetAPIServer(), cfg))
	})
}

// Issue #7215: webauthn.allow_software_authenticators.root_agent_x509_operator_proof
// reaches the API server, and absent means off.
func TestConfigureWebAuthn_RootAgentX509OperatorProof(t *testing.T) {
	for name, tc := range map[string]struct {
		allow *config.AllowSoftwareAuthenticatorsConfig
		want  bool
	}{
		"absent is off":    {nil, false},
		"set on":           {&config.AllowSoftwareAuthenticatorsConfig{RootAgentX509OperatorProof: true}, true},
		"root agents only": {&config.AllowSoftwareAuthenticatorsConfig{RootAgentAccounts: true}, false},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := newTestControllerServerConfig(t, &config.WebAuthnConfig{
				RPID:                        "cfgms.example.com",
				RPOrigins:                   []string{"https://cfgms.example.com"},
				AllowSoftwareAuthenticators: tc.allow,
			})
			srv, err := server.New(cfg, logging.NewNoopLogger())
			require.NoError(t, err)
			t.Cleanup(func() { _ = srv.Stop() })
			require.NoError(t, configureWebAuthn(srv.GetAPIServer(), cfg))
			assert.Equal(t, tc.want, srv.GetAPIServer().SoftwareAuthenticatorRootAgentX509OperatorProof())
		})
	}
}

// writeTPMRootPEM writes a CA certificate generated now to a PEM file and returns its path.
func writeTPMRootPEM(t *testing.T, dir, name string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "acme-corp tpm root " + name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return path
}

// Issue #6227: the TPM manufacturer roots a root agent registration must chain to come
// only from the PEM files controller.cfg names; an unreadable file or one with no
// certificate fails startup, and an empty list leaves no root installed.
func TestConfigureWebAuthn_RootAgentTPMRoots(t *testing.T) {
	newAPIServer := func(t *testing.T, roots []string) (*config.Config, *server.Server) {
		t.Helper()
		cfg := newTestControllerServerConfig(t, &config.WebAuthnConfig{
			RPID:      "cfgms.example.com",
			RPOrigins: []string{"https://cfgms.example.com"},
			AllowSoftwareAuthenticators: &config.AllowSoftwareAuthenticatorsConfig{
				RootAgentAccounts: true,
				RootAgentTPMRoots: roots,
			},
		})
		srv, err := server.New(cfg, logging.NewNoopLogger())
		require.NoError(t, err)
		t.Cleanup(func() { _ = srv.Stop() })
		return cfg, srv
	}

	t.Run("roots in several files reach the server", func(t *testing.T) {
		dir := t.TempDir()
		cfg, srv := newAPIServer(t, []string{writeTPMRootPEM(t, dir, "root.pem"), writeTPMRootPEM(t, dir, "intermediate.pem")})
		require.NoError(t, configureWebAuthn(srv.GetAPIServer(), cfg))
		assert.True(t, srv.GetAPIServer().RootAgentTPMRootsConfigured())
	})

	t.Run("an empty list installs no root", func(t *testing.T) {
		cfg, srv := newAPIServer(t, nil)
		require.NoError(t, configureWebAuthn(srv.GetAPIServer(), cfg))
		assert.False(t, srv.GetAPIServer().RootAgentTPMRootsConfigured(), "every root agent registration is refused")
	})

	t.Run("a missing file fails startup", func(t *testing.T) {
		cfg, srv := newAPIServer(t, []string{filepath.Join(t.TempDir(), "absent.pem")})
		err := configureWebAuthn(srv.GetAPIServer(), cfg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "root_agent_tpm_roots")
		assert.False(t, srv.GetAPIServer().RootAgentTPMRootsConfigured())
	})

	t.Run("a file with no certificate fails startup", func(t *testing.T) {
		dir := t.TempDir()
		empty := filepath.Join(dir, "empty.pem")
		require.NoError(t, os.WriteFile(empty, []byte("not a certificate\n"), 0o600))
		cfg, srv := newAPIServer(t, []string{writeTPMRootPEM(t, dir, "good.pem"), empty})
		err := configureWebAuthn(srv.GetAPIServer(), cfg)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "empty.pem")
		assert.False(t, srv.GetAPIServer().RootAgentTPMRootsConfigured(), "no partial root set is installed")
	})
}
