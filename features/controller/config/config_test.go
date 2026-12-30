// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

// TestDefaultConfig_TransportPopulated verifies DefaultConfig returns a Transport section with sensible defaults.
func TestDefaultConfig_TransportPopulated(t *testing.T) {
	cfg := DefaultConfig()
	require.NotNil(t, cfg.Transport, "Transport must be populated in DefaultConfig")

	assert.Equal(t, "0.0.0.0:4433", cfg.Transport.ListenAddr)
	assert.True(t, cfg.Transport.UseCertManager)
	assert.Equal(t, 50000, cfg.Transport.MaxConnections)
	assert.Equal(t, 30*time.Second, cfg.Transport.KeepalivePeriod.AsDuration())
	assert.Equal(t, 5*time.Minute, cfg.Transport.IdleTimeout.AsDuration())
}

func TestDefaultConfig_RequiresExplicitPrivateMetricsListener(t *testing.T) {
	cfg := DefaultConfig()
	assert.Empty(t, cfg.MetricsListenAddr,
		"metrics listener must not be silently defaulted by production configuration")
}

// TestDefaultConfig_ExternalURLEmpty verifies that DefaultConfig does not set a
// plausible-looking default for external_url. That field's entire purpose is
// external reachability — silently shipping https://localhost:8080 produces wrong
// admin bundles on any non-dev controller without a clear error.
func TestDefaultConfig_ExternalURLEmpty(t *testing.T) {
	cfg := DefaultConfig()
	assert.Empty(t, cfg.ExternalURL,
		"external_url must not be silently defaulted; operators must set it explicitly")
}

func TestValidatePrivateListenerAddress(t *testing.T) {
	t.Parallel()

	for _, address := range []string{
		"127.0.0.1:9090",
		"10.20.30.40:9090",
		"172.30.0.10:9090",
		"192.168.1.5:9090",
		"[::1]:9090",
		"[fd00::1]:9090",
	} {
		if err := ValidatePrivateListenerAddress(address); err != nil {
			t.Errorf("private address %q rejected: %v", address, err)
		}
	}

	for _, address := range []string{
		"",
		"0.0.0.0:9090",
		"[::]:9090",
		"8.8.8.8:9090",
		"metrics.example.com:9090",
		"127.0.0.1:0",
		"127.0.0.1:http",
		"127.0.0.1:65536",
	} {
		if err := ValidatePrivateListenerAddress(address); err == nil {
			t.Errorf("unsafe address %q accepted", address)
		}
	}
}

func TestLoadWithPath_PrivateMetricsListener(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "controller.cfg")
	require.NoError(t, os.WriteFile(configPath,
		[]byte("metrics_listen_addr: \"127.0.0.1:9090\"\n"), 0600))

	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1:9090", cfg.MetricsListenAddr)
	require.NoError(t, ValidatePrivateListenerAddress(cfg.MetricsListenAddr))
}

func TestLoadWithPath_PrivateMetricsListenerEnvOverride(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "controller.cfg")
	require.NoError(t, os.WriteFile(configPath,
		[]byte("metrics_listen_addr: \"127.0.0.1:9090\"\n"), 0600))
	t.Setenv("CFGMS_METRICS_LISTEN_ADDR", "10.20.30.40:9191")

	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)
	assert.Equal(t, "10.20.30.40:9191", cfg.MetricsListenAddr)
}

// TestTransportConfig_Validate_Valid verifies that a valid TransportConfig passes validation.
func TestTransportConfig_Validate_Valid(t *testing.T) {
	tc := &TransportConfig{
		ListenAddr:      "0.0.0.0:4433",
		UseCertManager:  true,
		MaxConnections:  1000,
		KeepalivePeriod: Duration(30 * time.Second),
		IdleTimeout:     Duration(5 * time.Minute),
	}
	assert.NoError(t, tc.Validate())
}

// TestTransportConfig_Validate_RejectsEmptyListenAddr verifies validation rejects empty listen_addr.
func TestTransportConfig_Validate_RejectsEmptyListenAddr(t *testing.T) {
	tc := &TransportConfig{
		ListenAddr:      "",
		MaxConnections:  1000,
		KeepalivePeriod: Duration(30 * time.Second),
	}
	err := tc.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "listen_addr")
}

// TestTransportConfig_Validate_RejectsZeroMaxConnections verifies validation rejects max_connections < 1.
func TestTransportConfig_Validate_RejectsZeroMaxConnections(t *testing.T) {
	tests := []struct {
		name string
		val  int
	}{
		{name: "zero", val: 0},
		{name: "negative", val: -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tc := &TransportConfig{
				ListenAddr:      "0.0.0.0:4433",
				MaxConnections:  tt.val,
				KeepalivePeriod: Duration(30 * time.Second),
			}
			err := tc.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "max_connections")
		})
	}
}

// TestTransportConfig_Validate_RejectsShortKeepalive verifies validation rejects keepalive_period < 1s.
func TestTransportConfig_Validate_RejectsShortKeepalive(t *testing.T) {
	tests := []struct {
		name string
		dur  time.Duration
	}{
		{name: "zero", dur: 0},
		{name: "500ms", dur: 500 * time.Millisecond},
		{name: "999ms", dur: 999 * time.Millisecond},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tc := &TransportConfig{
				ListenAddr:      "0.0.0.0:4433",
				MaxConnections:  1000,
				KeepalivePeriod: Duration(tt.dur),
			}
			err := tc.Validate()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "keepalive_period")
		})
	}
}

// TestTransportConfig_Validate_AcceptsExactlyOneSecondKeepalive verifies exactly 1s keepalive is valid.
func TestTransportConfig_Validate_AcceptsExactlyOneSecondKeepalive(t *testing.T) {
	tc := &TransportConfig{
		ListenAddr:      "0.0.0.0:4433",
		MaxConnections:  1,
		KeepalivePeriod: Duration(time.Second),
	}
	assert.NoError(t, tc.Validate())
}

// TestLoadWithPath_TransportSectionLoaded verifies the transport: YAML section is loaded correctly.
func TestLoadWithPath_TransportSectionLoaded(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "controller.cfg")

	content := `
transport:
  listen_addr: "0.0.0.0:5555"
  use_cert_manager: true
  max_connections: 25000
  keepalive_period: 1m
  idle_timeout: 10m
`
	require.NoError(t, os.WriteFile(configPath, []byte(content), 0600))

	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)
	require.NotNil(t, cfg.Transport)

	assert.Equal(t, "0.0.0.0:5555", cfg.Transport.ListenAddr)
	assert.True(t, cfg.Transport.UseCertManager)
	assert.Equal(t, 25000, cfg.Transport.MaxConnections)
	assert.Equal(t, time.Minute, cfg.Transport.KeepalivePeriod.AsDuration())
	assert.Equal(t, 10*time.Minute, cfg.Transport.IdleTimeout.AsDuration())
}

// TestLoadWithPath_TransportSectionFromYAML verifies transport: section is loaded from YAML.
func TestLoadWithPath_TransportSectionFromYAML(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "controller.cfg")

	content := `
transport:
  listen_addr: "0.0.0.0:4433"
  use_cert_manager: true
  max_connections: 50000
  keepalive_period: 30s
  idle_timeout: 5m
`
	require.NoError(t, os.WriteFile(configPath, []byte(content), 0600))

	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)
	require.NotNil(t, cfg.Transport)

	assert.Equal(t, "0.0.0.0:4433", cfg.Transport.ListenAddr)
	assert.True(t, cfg.Transport.UseCertManager)
}

// TestLoadWithPath_TransportEnvVar verifies CFGMS_TRANSPORT_LISTEN_ADDR overrides config.
func TestLoadWithPath_TransportEnvVar(t *testing.T) {
	t.Setenv("CFGMS_TRANSPORT_LISTEN_ADDR", "0.0.0.0:7777")

	cfg, err := Load()
	require.NoError(t, err)
	require.NotNil(t, cfg.Transport)
	assert.Equal(t, "0.0.0.0:7777", cfg.Transport.ListenAddr)
}

// TestLoadWithPath_TransportMaxConnectionsEnvVar verifies CFGMS_TRANSPORT_MAX_CONNECTIONS env var.
func TestLoadWithPath_TransportMaxConnectionsEnvVar(t *testing.T) {
	t.Setenv("CFGMS_TRANSPORT_MAX_CONNECTIONS", "12345")

	cfg, err := Load()
	require.NoError(t, err)
	require.NotNil(t, cfg.Transport)
	assert.Equal(t, 12345, cfg.Transport.MaxConnections)
}

// TestLoadWithPath_TransportKeepaliveEnvVar verifies CFGMS_TRANSPORT_KEEPALIVE_PERIOD env var.
func TestLoadWithPath_TransportKeepaliveEnvVar(t *testing.T) {
	t.Setenv("CFGMS_TRANSPORT_KEEPALIVE_PERIOD", "2m")

	cfg, err := Load()
	require.NoError(t, err)
	require.NotNil(t, cfg.Transport)
	assert.Equal(t, 2*time.Minute, cfg.Transport.KeepalivePeriod.AsDuration())
}

// TestLoadWithPath_TransportListenAddrEnvVar verifies CFGMS_TRANSPORT_LISTEN_ADDR overrides config.
func TestLoadWithPath_TransportListenAddrEnvVar(t *testing.T) {
	t.Setenv("CFGMS_TRANSPORT_LISTEN_ADDR", "0.0.0.0:4433")

	cfg, err := Load()
	require.NoError(t, err)
	require.NotNil(t, cfg.Transport)
	assert.Equal(t, "0.0.0.0:4433", cfg.Transport.ListenAddr,
		"CFGMS_TRANSPORT_LISTEN_ADDR must override transport.listen_addr")
}

// TestLoadWithPath_TransportEnvVarAppliesWhenSectionMissing was added in
// the Story #1919 fix-up after review feedback. The previous behaviour
// was to silently drop CFGMS_TRANSPORT_* env vars when the YAML config
// file omitted the `transport:` section entirely (cfg.Transport was nil
// at env-var application time and each env block was guarded by
// `&& cfg.Transport != nil`). The documented precedence is env > cfg >
// default, so an env-var set by the operator must always apply.
func TestLoadWithPath_TransportEnvVarAppliesWhenSectionMissing(t *testing.T) {
	// A minimal config YAML with NO transport: block. Mimics a
	// production config that wants to opt out of the canonical defaults
	// and configure the transport entirely via env vars (e.g. a green
	// controller standing up next to a blue one with shared cfg).
	dir := t.TempDir()
	cfgPath := dir + "/controller.cfg"
	require.NoError(t, os.WriteFile(cfgPath, []byte(`
listen_addr: ":9080"
external_url: "https://localhost:9080"
data_dir: "/tmp/cfgms-data"
log_level: "info"
`), 0o600))

	t.Setenv("CFGMS_TRANSPORT_LISTEN_ADDR", "0.0.0.0:4434")
	t.Setenv("CFGMS_TRANSPORT_MAX_CONNECTIONS", "9999")

	cfg, err := LoadWithPath(cfgPath)
	require.NoError(t, err)
	require.NotNil(t, cfg.Transport,
		"Transport must be materialised when env var is set, even if YAML omits the section")
	assert.Equal(t, "0.0.0.0:4434", cfg.Transport.ListenAddr,
		"CFGMS_TRANSPORT_LISTEN_ADDR must apply even when transport: section is omitted from YAML")
	assert.Equal(t, 9999, cfg.Transport.MaxConnections,
		"CFGMS_TRANSPORT_MAX_CONNECTIONS must apply even when transport: section is omitted from YAML")
}

// TestDuration_UnmarshalYAML verifies Duration type parses human-readable strings from YAML.
func TestDuration_UnmarshalYAML(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "controller.cfg")

	content := `
transport:
  listen_addr: "0.0.0.0:4433"
  use_cert_manager: true
  max_connections: 1000
  keepalive_period: 45s
  idle_timeout: 15m
`
	require.NoError(t, os.WriteFile(configPath, []byte(content), 0600))

	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)
	require.NotNil(t, cfg.Transport)

	assert.Equal(t, 45*time.Second, cfg.Transport.KeepalivePeriod.AsDuration())
	assert.Equal(t, 15*time.Minute, cfg.Transport.IdleTimeout.AsDuration())
}

// TestDuration_AsDuration verifies AsDuration returns the underlying time.Duration.
func TestDuration_AsDuration(t *testing.T) {
	d := Duration(30 * time.Second)
	assert.Equal(t, 30*time.Second, d.AsDuration())
}

// TestLoadWithPath_DefaultConfigHasTransport verifies Config has Transport section.
func TestLoadWithPath_DefaultConfigHasTransport(t *testing.T) {
	cfg := DefaultConfig()

	require.NotNil(t, cfg.Transport, "Transport must be present as unified section")
}

// TestLoadWithPath_NoConfigFileUsesDefaults verifies defaults are used when no config file exists.
func TestLoadWithPath_NoConfigFileUsesDefaults(t *testing.T) {
	cfg, err := Load()
	require.NoError(t, err)
	require.NotNil(t, cfg.Transport)

	// Should have the same defaults as DefaultConfig
	defaults := DefaultConfig()
	assert.Equal(t, defaults.Transport.ListenAddr, cfg.Transport.ListenAddr)
	assert.Equal(t, defaults.Transport.MaxConnections, cfg.Transport.MaxConnections)
	assert.Equal(t, defaults.Transport.KeepalivePeriod, cfg.Transport.KeepalivePeriod)
	assert.Equal(t, defaults.Transport.IdleTimeout, cfg.Transport.IdleTimeout)
}

// TestRegistrationConfigDefaults verifies that a config YAML with no registration block
// leaves Registration nil, signalling the server to seed the auto-approve workflow (Issue #1527).
func TestRegistrationConfigDefaults(t *testing.T) {
	yamlInput := `listen_addr: "127.0.0.1:8080"` + "\n"

	cfg := &Config{}
	err := yaml.Unmarshal([]byte(yamlInput), cfg)
	require.NoError(t, err)

	assert.Nil(t, cfg.Registration, "Registration should be nil when no registration block is present")
}

// TestRegistrationConfigManualReview verifies that a config YAML with registration.workflow: manual-review
// is parsed correctly (Issue #1527).
func TestRegistrationConfigManualReview(t *testing.T) {
	yamlInput := "registration:\n  workflow: manual-review\n"

	cfg := &Config{}
	err := yaml.Unmarshal([]byte(yamlInput), cfg)
	require.NoError(t, err)

	require.NotNil(t, cfg.Registration)
	assert.Equal(t, "manual-review", cfg.Registration.Workflow)
}

// TestRegistrationConfigAutoApprove verifies that an explicit auto-approve workflow value is parsed (Issue #1527).
func TestRegistrationConfigAutoApprove(t *testing.T) {
	yamlInput := "registration:\n  workflow: auto-approve\n"

	cfg := &Config{}
	err := yaml.Unmarshal([]byte(yamlInput), cfg)
	require.NoError(t, err)

	require.NotNil(t, cfg.Registration)
	assert.Equal(t, "auto-approve", cfg.Registration.Workflow)
}

// TestLoadWithPath_RegistrationWorkflowEnvVar verifies CFGMS_REGISTRATION_WORKFLOW
// creates the Registration section when absent and sets the workflow (Issue #1695).
func TestLoadWithPath_RegistrationWorkflowEnvVar(t *testing.T) {
	t.Setenv("CFGMS_REGISTRATION_WORKFLOW", "auto-approve")

	cfg, err := Load()
	require.NoError(t, err)
	require.NotNil(t, cfg.Registration,
		"CFGMS_REGISTRATION_WORKFLOW must create the Registration section when absent")
	assert.Equal(t, "auto-approve", cfg.Registration.Workflow)
}

// TestLoadWithPath_RegistrationWorkflowEnvVarOverridesFile verifies the env var
// overrides a workflow value loaded from the config file (Issue #1695).
func TestLoadWithPath_RegistrationWorkflowEnvVarOverridesFile(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "controller.cfg")
	require.NoError(t, os.WriteFile(configPath,
		[]byte("registration:\n  workflow: manual-review\n"), 0600))

	t.Setenv("CFGMS_REGISTRATION_WORKFLOW", "auto-approve")

	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)
	require.NotNil(t, cfg.Registration)
	assert.Equal(t, "auto-approve", cfg.Registration.Workflow,
		"CFGMS_REGISTRATION_WORKFLOW must override registration.workflow from the config file")
}

// TestLoadWithPath_RegistrationWorkflowUnsetLeavesDefault verifies an unset
// env var does not create or mutate the Registration section (Issue #1695).
func TestLoadWithPath_RegistrationWorkflowUnsetLeavesDefault(t *testing.T) {
	// Explicitly clear the env var so the test is deterministic even if a CI
	// runner sets CFGMS_REGISTRATION_WORKFLOW in its ambient environment.
	t.Setenv("CFGMS_REGISTRATION_WORKFLOW", "")

	cfg, err := Load()
	require.NoError(t, err)
	assert.Nil(t, cfg.Registration,
		"Registration must stay nil when CFGMS_REGISTRATION_WORKFLOW is unset and no config file is present")
}

// TestRegistrationConfig_GetIPTrustThreshold verifies the IP-trust threshold
// getter covers all three cases: nil receiver, zero value, and configured value
// (Issue #1694).
func TestRegistrationConfig_GetIPTrustThreshold(t *testing.T) {
	// Nil receiver returns the 30-minute default.
	var rc *RegistrationConfig
	assert.Equal(t, 30*time.Minute, rc.GetIPTrustThreshold(),
		"nil RegistrationConfig must default to 30 minutes")

	// Zero value returns the 30-minute default.
	zero := &RegistrationConfig{}
	assert.Equal(t, 30*time.Minute, zero.GetIPTrustThreshold(),
		"zero IPTrustThreshold must default to 30 minutes")

	// Configured value is returned as-is.
	configured := &RegistrationConfig{IPTrustThreshold: Duration(45 * time.Minute)}
	assert.Equal(t, 45*time.Minute, configured.GetIPTrustThreshold(),
		"configured threshold must be returned unchanged")
}

// TestRegistrationConfig_IPTrustThreshold_YAML verifies that the ip_trust_threshold
// field is correctly parsed from YAML (Issue #1694).
func TestRegistrationConfig_IPTrustThreshold_YAML(t *testing.T) {
	yamlInput := "registration:\n  workflow: manual-review\n  ip_trust_threshold: 45m\n"

	cfg := &Config{}
	err := yaml.Unmarshal([]byte(yamlInput), cfg)
	require.NoError(t, err)

	require.NotNil(t, cfg.Registration)
	assert.Equal(t, 45*time.Minute, cfg.Registration.GetIPTrustThreshold(),
		"ip_trust_threshold must be parsed from YAML duration string")
}

// TestRegistrationConfig_GetIPTrustDarkWindow verifies the dark-window getter
// covers nil receiver, zero value, and configured value (Issue #1697).
func TestRegistrationConfig_GetIPTrustDarkWindow(t *testing.T) {
	var rc *RegistrationConfig
	assert.Equal(t, 30*24*time.Hour, rc.GetIPTrustDarkWindow(),
		"nil RegistrationConfig must default to 30 days")

	zero := &RegistrationConfig{}
	assert.Equal(t, 30*24*time.Hour, zero.GetIPTrustDarkWindow(),
		"zero IPTrustDarkWindow must default to 30 days")

	configured := &RegistrationConfig{IPTrustDarkWindow: Duration(7 * 24 * time.Hour)}
	assert.Equal(t, 7*24*time.Hour, configured.GetIPTrustDarkWindow(),
		"configured dark window must be returned unchanged")
}

// TestRegistrationConfig_GetPendingReviewTimeout verifies the pending timeout
// getter covers nil receiver, zero value, and configured value (Issue #1697).
func TestRegistrationConfig_GetPendingReviewTimeout(t *testing.T) {
	var rc *RegistrationConfig
	assert.Equal(t, 5*24*time.Hour, rc.GetPendingReviewTimeout(),
		"nil RegistrationConfig must default to 5 days")

	zero := &RegistrationConfig{}
	assert.Equal(t, 5*24*time.Hour, zero.GetPendingReviewTimeout(),
		"zero PendingReviewTimeout must default to 5 days")

	configured := &RegistrationConfig{PendingReviewTimeout: Duration(3 * 24 * time.Hour)}
	assert.Equal(t, 3*24*time.Hour, configured.GetPendingReviewTimeout(),
		"configured timeout must be returned unchanged")
}

// TestRegistrationConfig_DarkWindowAndTimeout_YAML verifies that
// ip_trust_dark_window and pending_review_timeout parse from YAML (Issue #1697).
// Uses non-default values (14 days / 3 days) so the assertion only passes when
// YAML unmarshaling actually populated the fields.
func TestRegistrationConfig_DarkWindowAndTimeout_YAML(t *testing.T) {
	yamlInput := "registration:\n  ip_trust_dark_window: 336h\n  pending_review_timeout: 72h\n"

	cfg := &Config{}
	require.NoError(t, yaml.Unmarshal([]byte(yamlInput), cfg))
	require.NotNil(t, cfg.Registration)

	assert.Equal(t, 14*24*time.Hour, cfg.Registration.GetIPTrustDarkWindow(),
		"336h must parse to 14 days")
	assert.Equal(t, 3*24*time.Hour, cfg.Registration.GetPendingReviewTimeout(),
		"72h must parse to 3 days")
}

// TestRegistrationConfig_GetEnrollmentLinkTTL verifies the enrollment-link TTL
// getter covers nil receiver, zero value, and configured value (Issue #2966).
func TestRegistrationConfig_GetEnrollmentLinkTTL(t *testing.T) {
	var rc *RegistrationConfig
	assert.Equal(t, 72*time.Hour, rc.GetEnrollmentLinkTTL(),
		"nil RegistrationConfig must default to 72 hours")

	zero := &RegistrationConfig{}
	assert.Equal(t, 72*time.Hour, zero.GetEnrollmentLinkTTL(),
		"zero EnrollmentLinkTTL must default to 72 hours")

	configured := &RegistrationConfig{EnrollmentLinkTTL: Duration(24 * time.Hour)}
	assert.Equal(t, 24*time.Hour, configured.GetEnrollmentLinkTTL(),
		"configured TTL must be returned unchanged")
}

// TestRegistrationConfig_EnrollmentLinkTTL_YAML verifies that enrollment_link_ttl
// is parsed from YAML (Issue #2966). Uses a non-default value (24h) so the
// assertion only passes when YAML unmarshaling actually populated the field.
func TestRegistrationConfig_EnrollmentLinkTTL_YAML(t *testing.T) {
	yamlInput := "registration:\n  enrollment_link_ttl: 24h\n"

	cfg := &Config{}
	require.NoError(t, yaml.Unmarshal([]byte(yamlInput), cfg))
	require.NotNil(t, cfg.Registration)

	assert.Equal(t, 24*time.Hour, cfg.Registration.GetEnrollmentLinkTTL(),
		"enrollment_link_ttl: 24h must parse to 24 hours")
}

// TestHAMode_YAML verifies that ha.mode: cluster is parsed correctly (Issue #2119).
func TestHAMode_YAML(t *testing.T) {
	yamlInput := "ha:\n  mode: cluster\n"

	cfg := &Config{}
	require.NoError(t, yaml.Unmarshal([]byte(yamlInput), cfg))

	require.NotNil(t, cfg.HA, "HA config must be populated when ha block is present")
	assert.Equal(t, "cluster", cfg.HA.Mode,
		"ha.mode: cluster must parse to the string \"cluster\"")
	assert.True(t, cfg.HA.IsClusterMode(), "IsClusterMode() must return true for mode=cluster")
}

// TestHAMode_YAML_Single verifies that ha.mode: single is parsed correctly.
func TestHAMode_YAML_Single(t *testing.T) {
	yamlInput := "ha:\n  mode: single\n"

	cfg := &Config{}
	require.NoError(t, yaml.Unmarshal([]byte(yamlInput), cfg))

	require.NotNil(t, cfg.HA)
	assert.Equal(t, "single", cfg.HA.Mode)
	assert.False(t, cfg.HA.IsClusterMode())
}

// TestHAMode_YAML_Absent verifies that omitting ha block leaves HA nil.
func TestHAMode_YAML_Absent(t *testing.T) {
	yamlInput := "listen_addr: \"127.0.0.1:8080\"\n"

	cfg := &Config{}
	require.NoError(t, yaml.Unmarshal([]byte(yamlInput), cfg))

	assert.Nil(t, cfg.HA, "HA config must be nil when the ha block is absent")
}

// TestHAModeEnvVar verifies that CFGMS_HA_MODE overrides ha.mode from YAML (Issue #2119).
func TestHAModeEnvVar(t *testing.T) {
	t.Setenv("CFGMS_HA_MODE", "cluster")
	// Clear CFGMS_STORAGE_CLUSTER_POSTGRES_DSN so it doesn't interfere.
	t.Setenv("CFGMS_STORAGE_CLUSTER_POSTGRES_DSN", "")

	cfg, err := Load()
	require.NoError(t, err)

	require.NotNil(t, cfg.HA, "CFGMS_HA_MODE must materialise the HA config section")
	assert.Equal(t, "cluster", cfg.HA.Mode,
		"CFGMS_HA_MODE=cluster must set ha.Mode to \"cluster\"")
	assert.True(t, cfg.HA.IsClusterMode())
}

// TestClusterStorageConfig_YAML verifies that storage.cluster.postgres_dsn and
// storage.cluster.session_hmac_key are parsed (Issues #2119, #3127).
func TestClusterStorageConfig_YAML(t *testing.T) {
	yamlInput := `
storage:
  cluster:
    postgres_dsn: "host=pg.example.com port=5432 dbname=cfgms user=cfgms password=secret sslmode=require"
    session_hmac_key: "yaml-session-hmac-key"
    s3:
      bucket: "cfgms-installers"
      region: "us-east-1"
`
	cfg := &Config{}
	require.NoError(t, yaml.Unmarshal([]byte(yamlInput), cfg))

	require.NotNil(t, cfg.Storage.Cluster, "storage.cluster must be populated")
	assert.Equal(t,
		"host=pg.example.com port=5432 dbname=cfgms user=cfgms password=secret sslmode=require",
		cfg.Storage.Cluster.PostgresDSN)
	assert.Equal(t, "yaml-session-hmac-key", cfg.Storage.Cluster.SessionHMACKey,
		"storage.cluster.session_hmac_key must be parsed from YAML")
	require.NotNil(t, cfg.Storage.Cluster.S3)
	assert.Equal(t, "cfgms-installers", cfg.Storage.Cluster.S3["bucket"])
	assert.Equal(t, "us-east-1", cfg.Storage.Cluster.S3["region"])
}

// TestClusterStorageDSNEnvVar verifies that CFGMS_STORAGE_CLUSTER_POSTGRES_DSN overrides
// storage.cluster.postgres_dsn (Issue #2119).
func TestClusterStorageDSNEnvVar(t *testing.T) {
	t.Setenv("CFGMS_STORAGE_CLUSTER_POSTGRES_DSN", "host=override.pg port=5432 dbname=cfgms user=cfgms password=test sslmode=disable")
	t.Setenv("CFGMS_HA_MODE", "") // clear so HA mode is not set by env

	cfg, err := Load()
	require.NoError(t, err)

	require.NotNil(t, cfg.Storage.Cluster,
		"CFGMS_STORAGE_CLUSTER_POSTGRES_DSN must materialise storage.cluster")
	assert.Equal(t,
		"host=override.pg port=5432 dbname=cfgms user=cfgms password=test sslmode=disable",
		cfg.Storage.Cluster.PostgresDSN)
}

// TestClusterStorageSessionHMACKeyEnvVar verifies that
// CFGMS_STORAGE_CLUSTER_SESSION_HMAC_KEY materialises storage.cluster and populates
// storage.cluster.session_hmac_key when no config file supplies it (Issue #3127).
func TestClusterStorageSessionHMACKeyEnvVar(t *testing.T) {
	t.Setenv("CFGMS_STORAGE_CLUSTER_SESSION_HMAC_KEY", "env-session-hmac-key")
	t.Setenv("CFGMS_STORAGE_CLUSTER_POSTGRES_DSN", "") // clear so only the HMAC key is set by env
	t.Setenv("CFGMS_HA_MODE", "")                      // clear so HA mode is not set by env

	cfg, err := Load()
	require.NoError(t, err)

	require.NotNil(t, cfg.Storage.Cluster,
		"CFGMS_STORAGE_CLUSTER_SESSION_HMAC_KEY must materialise storage.cluster")
	assert.Equal(t, "env-session-hmac-key", cfg.Storage.Cluster.SessionHMACKey)
}

// TestClusterStorageSessionHMACKeyEnvVarOverridesYAML verifies that
// CFGMS_STORAGE_CLUSTER_SESSION_HMAC_KEY takes precedence over a session_hmac_key
// supplied by the config file, and that an unset env var leaves the YAML value intact
// (Issue #3127). The key backs bearer-token hashing, so operators must be able to keep
// it out of the on-disk config.
func TestClusterStorageSessionHMACKeyEnvVarOverridesYAML(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "controller.cfg")

	content := `
storage:
  cluster:
    postgres_dsn: "host=pg.example.com port=5432 dbname=cfgms user=cfgms sslmode=require"
    session_hmac_key: "${CFGMS_TEST_YAML_HMAC}"
`
	require.NoError(t, os.WriteFile(configPath, []byte(content), 0600))

	t.Setenv("CFGMS_STORAGE_CLUSTER_POSTGRES_DSN", "") // clear so the YAML DSN is not overridden
	t.Setenv("CFGMS_HA_MODE", "")                      // clear so HA mode is not set by env

	t.Setenv("CFGMS_TEST_YAML_HMAC", "from-yaml")
	// Env var unset: the YAML value survives.
	t.Setenv("CFGMS_STORAGE_CLUSTER_SESSION_HMAC_KEY", "")
	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)
	require.NotNil(t, cfg.Storage.Cluster)
	assert.Equal(t, "from-yaml", cfg.Storage.Cluster.SessionHMACKey,
		"an empty env var must not clobber the config-file session_hmac_key")

	// Env var set: it wins over the YAML value.
	t.Setenv("CFGMS_STORAGE_CLUSTER_SESSION_HMAC_KEY", "from-env")
	cfg, err = LoadWithPath(configPath)
	require.NoError(t, err)
	require.NotNil(t, cfg.Storage.Cluster)
	assert.Equal(t, "from-env", cfg.Storage.Cluster.SessionHMACKey,
		"CFGMS_STORAGE_CLUSTER_SESSION_HMAC_KEY must override storage.cluster.session_hmac_key")
	assert.Equal(t, "host=pg.example.com port=5432 dbname=cfgms user=cfgms sslmode=require",
		cfg.Storage.Cluster.PostgresDSN,
		"overriding the HMAC key must not disturb the sibling postgres_dsn")
}

// --- Deployment Ring Config tests (Issue #2271) ---

// TestDeploymentRings_YAML_ParsesCorrectly verifies the deployment_rings section
// is parsed from YAML with all fields populated.
func TestDeploymentRings_YAML_ParsesCorrectly(t *testing.T) {
	yamlInput := `
deployment_rings:
  fallback_ring: early
  rings:
    - name: pre-release
      desired_version: "v0.6.0-rc1"
    - name: early
      desired_version: "v0.5.21"
      soak: 24h
      halt_threshold: 0.05
      concurrency_limit: 10
    - name: default
      desired_version: "v0.5.20"
    - name: stable
      desired_version: "v0.5.19"
`
	cfg := &Config{}
	require.NoError(t, yaml.Unmarshal([]byte(yamlInput), cfg))

	require.NotNil(t, cfg.DeploymentRings, "deployment_rings must be populated")
	assert.Equal(t, "early", cfg.DeploymentRings.FallbackRing)
	require.Len(t, cfg.DeploymentRings.Rings, 4)
	assert.Equal(t, "pre-release", cfg.DeploymentRings.Rings[0].Name)
	assert.Equal(t, "v0.6.0-rc1", cfg.DeploymentRings.Rings[0].DesiredVersion)
	assert.Equal(t, "early", cfg.DeploymentRings.Rings[1].Name)
	assert.Equal(t, "v0.5.21", cfg.DeploymentRings.Rings[1].DesiredVersion)
	assert.Equal(t, 24*time.Hour, cfg.DeploymentRings.Rings[1].Soak.AsDuration())
	assert.InDelta(t, 0.05, cfg.DeploymentRings.Rings[1].HaltThreshold, 1e-9)
	assert.Equal(t, 10, cfg.DeploymentRings.Rings[1].ConcurrencyLimit)
}

// TestDeploymentRings_Absent_LeavesNil verifies that omitting deployment_rings leaves the
// field nil, signalling use of the default ring set.
func TestDeploymentRings_Absent_LeavesNil(t *testing.T) {
	yamlInput := `listen_addr: "127.0.0.1:8080"` + "\n"

	cfg := &Config{}
	require.NoError(t, yaml.Unmarshal([]byte(yamlInput), cfg))

	assert.Nil(t, cfg.DeploymentRings, "deployment_rings must be nil when absent")
}

// TestValidateDeploymentRingConfig_Valid verifies that a well-formed ring config passes.
func TestValidateDeploymentRingConfig_Valid(t *testing.T) {
	rc := DeploymentRingConfig{
		FallbackRing: "default",
		Rings: []RingSpec{
			{Name: "pre-release"},
			{Name: "early"},
			{Name: "default", DesiredVersion: "v0.5.21"},
			{Name: "stable"},
		},
	}
	assert.NoError(t, ValidateDeploymentRingConfig(rc))
}

// TestValidateDeploymentRingConfig_RejectsDuplicateNames verifies that duplicate ring
// names are rejected at startup.
func TestValidateDeploymentRingConfig_RejectsDuplicateNames(t *testing.T) {
	rc := DeploymentRingConfig{
		FallbackRing: "early",
		Rings: []RingSpec{
			{Name: "early"},
			{Name: "default"},
			{Name: "early"}, // duplicate
		},
	}
	err := ValidateDeploymentRingConfig(rc)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "duplicate ring name")
	assert.Contains(t, err.Error(), "early")
}

// TestValidateDeploymentRingConfig_RejectsUnknownFallbackRing verifies that a
// fallback_ring not in the declared set is rejected at startup.
func TestValidateDeploymentRingConfig_RejectsUnknownFallbackRing(t *testing.T) {
	rc := DeploymentRingConfig{
		FallbackRing: "canary",
		Rings: []RingSpec{
			{Name: "pre-release"},
			{Name: "default"},
		},
	}
	err := ValidateDeploymentRingConfig(rc)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "fallback_ring")
	assert.Contains(t, err.Error(), "canary")
}

// TestValidateDeploymentRingConfig_RejectsInvalidName verifies that ring names not
// matching ^[a-z][a-z0-9-]{0,31}$ are rejected.
func TestValidateDeploymentRingConfig_RejectsInvalidName(t *testing.T) {
	tests := []struct {
		name    string
		invalid string
	}{
		{"uppercase", "Early"},
		{"starts-with-digit", "1early"},
		{"has-underscore", "early_ring"},
		{"too-long", "a" + "b0123456789012345678901234567890"}, // 33 chars
		{"empty", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rc := DeploymentRingConfig{
				Rings: []RingSpec{{Name: tt.invalid}},
			}
			err := ValidateDeploymentRingConfig(rc)
			require.Error(t, err, "ring name %q must be rejected", tt.invalid)
		})
	}
}

// TestConfig_ValidateDeploymentRings_AbsentIsNil verifies nil DeploymentRings is always valid.
func TestConfig_ValidateDeploymentRings_AbsentIsNil(t *testing.T) {
	cfg := &Config{}
	assert.NoError(t, cfg.ValidateDeploymentRings(),
		"nil DeploymentRings must be valid (defaults apply)")
}

// TestConfig_EffectiveRings_DefaultsApplied verifies EffectiveRings returns the four
// default rings when DeploymentRings is nil.
func TestConfig_EffectiveRings_DefaultsApplied(t *testing.T) {
	cfg := &Config{}
	rings := cfg.EffectiveRings()

	require.Len(t, rings.Rings, 4, "must return the four default rings")
	assert.Equal(t, "pre-release", rings.Rings[0].Name)
	assert.Equal(t, "early", rings.Rings[1].Name)
	assert.Equal(t, "default", rings.Rings[2].Name)
	assert.Equal(t, "stable", rings.Rings[3].Name)
	assert.Equal(t, "default", rings.FallbackRing)
}

// TestConfig_EffectiveRings_ConfigOverride verifies EffectiveRings returns the
// operator-configured rings when present, with fallback_ring defaulted to "default".
func TestConfig_EffectiveRings_ConfigOverride(t *testing.T) {
	cfg := &Config{
		DeploymentRings: &DeploymentRingConfig{
			Rings: []RingSpec{
				{Name: "beta", DesiredVersion: "v0.6.0"},
				{Name: "stable", DesiredVersion: "v0.5.21"},
			},
		},
		// FallbackRing deliberately left empty — should default to "default"
	}
	rings := cfg.EffectiveRings()

	require.Len(t, rings.Rings, 2)
	assert.Equal(t, "beta", rings.Rings[0].Name)
	assert.Equal(t, DefaultFallbackRing, rings.FallbackRing,
		"empty fallback_ring must default to the constant DefaultFallbackRing")
}

// TestDeploymentRings_LoadWithPath verifies deployment_rings is loaded from a config file.
func TestDeploymentRings_LoadWithPath(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "controller.cfg")

	content := `
deployment_rings:
  fallback_ring: default
  rings:
    - name: pre-release
      desired_version: "v0.6.0"
    - name: early
      desired_version: "v0.5.21"
    - name: default
      desired_version: "v0.5.20"
    - name: stable
      desired_version: "v0.5.19"
`
	require.NoError(t, os.WriteFile(configPath, []byte(content), 0600))

	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)
	require.NotNil(t, cfg.DeploymentRings)
	assert.Len(t, cfg.DeploymentRings.Rings, 4)
	assert.Equal(t, "v0.6.0", cfg.DeploymentRings.Rings[0].DesiredVersion)
	assert.Equal(t, "default", cfg.DeploymentRings.FallbackRing)
}

// TestLoadWithPath_Tier1BootstrapTemplate_SetsExternalAddress verifies that a config
// mirroring the tier1-bootstrap.sh generated template populates Transport.ExternalAddress.
// Regression test for Issue #3170: the bootstrap template omitted external_address from
// the transport: block, causing controllers to crash on startup.
func TestLoadWithPath_Tier1BootstrapTemplate_SetsExternalAddress(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "controller.cfg")
	// Minimal fragment matching the fixed tier1-bootstrap.sh template output.
	require.NoError(t, os.WriteFile(configPath, []byte(`
external_url: "https://ctrl.tier1.lab:9080"
listen_addr: "0.0.0.0:9080"
metrics_listen_addr: "127.0.0.1:9090"
transport:
  listen_addr: "0.0.0.0:4433"
  external_address: "ctrl.tier1.lab"
  use_cert_manager: true
  max_connections: 50000
  keepalive_period: "30s"
  idle_timeout: "5m"
`), 0600))

	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)
	require.NotNil(t, cfg.Transport, "Transport block must be parsed")
	assert.NotEmpty(t, cfg.Transport.ExternalAddress,
		"Transport.ExternalAddress must be populated from the bootstrap template")
	assert.Equal(t, "ctrl.tier1.lab", cfg.Transport.ExternalAddress)
	assert.Equal(t, "https://ctrl.tier1.lab:9080", cfg.ExternalURL)
}

// TestValidateCAPath_RejectsNonCAFinalComponent verifies that a ca_path not ending in
// "ca" is rejected at load time with an actionable error naming both the configured
// path and the wrongly-derived parent directory — so a misconfiguration that would
// silently write CA files to the wrong location fails loudly instead.
func TestValidateCAPath_RejectsNonCAFinalComponent(t *testing.T) {
	t.Parallel()

	cases := []struct {
		caPath     string
		wantParent string
	}{
		{caPath: "/etc/cfgms/my-ca", wantParent: "/etc/cfgms"},
		{caPath: "/var/lib/cfgms/certs", wantParent: "/var/lib/cfgms"},
		{caPath: "/tmp/certs/", wantParent: "/tmp"},
	}
	for _, tc := range cases {
		t.Run(tc.caPath, func(t *testing.T) {
			err := ValidateCAPath(tc.caPath)
			require.Error(t, err, "ca_path %q should be rejected", tc.caPath)
			assert.Contains(t, err.Error(), tc.caPath, "error must name the configured ca_path")
			assert.Contains(t, err.Error(), tc.wantParent, "error must name the wrongly-derived parent")
		})
	}
}

// TestValidateCAPath_AcceptsCAFinalComponent verifies that paths ending in "ca"
// (the only valid convention) pass validation.
func TestValidateCAPath_AcceptsCAFinalComponent(t *testing.T) {
	t.Parallel()

	for _, caPath := range []string{
		"/var/lib/cfgms/certs/ca",
		"/etc/cfgms/ca",
		"certs/ca",
		"/var/lib/cfgms/certs/ca/",
	} {
		t.Run(caPath, func(t *testing.T) {
			assert.NoError(t, ValidateCAPath(caPath), "ca_path %q should be accepted", caPath)
		})
	}
}

// TestLoadWithPath_RejectsCAPathNotEndingInCA verifies that LoadWithPath returns a
// descriptive error when certificate.ca_path does not end in "ca", naming both the
// configured value and the wrongly-derived parent — the repro path from Issue #3171
// (misconfigured ca_path silently fell back to relative defaults).
func TestLoadWithPath_RejectsCAPathNotEndingInCA(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "controller.cfg")
	require.NoError(t, os.WriteFile(configPath, []byte(`
certificate:
  enable_cert_management: true
  ca_path: "/etc/cfgms/my-ca"
`), 0600))

	_, err := LoadWithPath(configPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "/etc/cfgms/my-ca", "error must name the configured ca_path")
	assert.Contains(t, err.Error(), "/etc/cfgms", "error must name the wrongly-derived parent")
}

// TestLoadWithPath_AcceptsCAPathEndingInCA verifies that LoadWithPath succeeds when
// certificate.ca_path ends in "ca", the required convention.
func TestLoadWithPath_AcceptsCAPathEndingInCA(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "controller.cfg")
	require.NoError(t, os.WriteFile(configPath, []byte(`
certificate:
  enable_cert_management: true
  ca_path: "/var/lib/cfgms/certs/ca"
`), 0600))

	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)
	assert.Equal(t, "/var/lib/cfgms/certs/ca", cfg.Certificate.CAPath)
}

// TestLoadWithPath_CertPath_RelativeResolvesToConfigFileDir verifies that a relative
// cert_path in the config file is resolved to an absolute path rooted at the config
// file's directory, removing CWD-dependence (Issue #3197).
func TestLoadWithPath_CertPath_RelativeResolvesToConfigFileDir(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "controller.cfg")
	require.NoError(t, os.WriteFile(configPath, []byte("cert_path: certs/\n"), 0600))

	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)

	want := filepath.Join(dir, "certs")
	assert.Equal(t, want, cfg.CertPath,
		"relative cert_path must resolve to <configDir>/certs, not CWD-relative")
	assert.True(t, filepath.IsAbs(cfg.CertPath),
		"cert_path must be absolute after loading from config file")
}

// TestLoadWithPath_CertPath_AbsoluteHonoured verifies that an absolute cert_path
// in the config file is used unchanged (Issue #3197).
func TestLoadWithPath_CertPath_AbsoluteHonoured(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "controller.cfg")
	absoluteCertPath := filepath.Join(t.TempDir(), "mycerts")
	require.NoError(t, os.WriteFile(configPath,
		[]byte("cert_path: "+absoluteCertPath+"\n"), 0600))

	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)

	assert.Equal(t, absoluteCertPath, cfg.CertPath,
		"absolute cert_path must be used unchanged")
}

// --- TenantAdminConfig accessors (ADR-027, Issue #3182) ---

// TestTenantAdminConfig_GetDeleteHoldPeriod covers every branch of the accessor:
// a nil receiver (section absent from the config file), a present section that
// leaves delete_hold_period unset (zero value), and an explicit override.
func TestTenantAdminConfig_GetDeleteHoldPeriod(t *testing.T) {
	const defaultHold = 720 * time.Hour

	tests := []struct {
		name string
		cfg  *TenantAdminConfig
		want time.Duration
	}{
		{
			name: "nil receiver defaults to 30 days",
			cfg:  nil,
			want: defaultHold,
		},
		{
			name: "zero value defaults to 30 days",
			cfg:  &TenantAdminConfig{},
			want: defaultHold,
		},
		{
			name: "explicit zero duration defaults to 30 days",
			cfg:  &TenantAdminConfig{DeleteHoldPeriod: Duration(0)},
			want: defaultHold,
		},
		{
			name: "configured value is honoured",
			cfg:  &TenantAdminConfig{DeleteHoldPeriod: Duration(2 * time.Hour)},
			want: 2 * time.Hour,
		},
		{
			name: "sub-second value is honoured",
			cfg:  &TenantAdminConfig{DeleteHoldPeriod: Duration(time.Millisecond)},
			want: time.Millisecond,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.cfg.GetDeleteHoldPeriod())
		})
	}
}

// TestTenantAdminConfig_GetDeleteRequiresDualControl covers every branch: nil
// receiver, present section with the pointer unset, and both explicit values.
// The default must be true — dual control is fail-closed.
func TestTenantAdminConfig_GetDeleteRequiresDualControl(t *testing.T) {
	dualControlOn := true
	dualControlOff := false

	tests := []struct {
		name string
		cfg  *TenantAdminConfig
		want bool
	}{
		{
			name: "nil receiver requires dual control",
			cfg:  nil,
			want: true,
		},
		{
			name: "unset pointer requires dual control",
			cfg:  &TenantAdminConfig{},
			want: true,
		},
		{
			name: "explicit true requires dual control",
			cfg:  &TenantAdminConfig{DeleteRequiresDualControl: &dualControlOn},
			want: true,
		},
		{
			name: "explicit false disables dual control",
			cfg:  &TenantAdminConfig{DeleteRequiresDualControl: &dualControlOff},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.cfg.GetDeleteRequiresDualControl())
		})
	}
}

// TestTenantAdminConfig_YAMLRoundTrip verifies the accessors read what the YAML
// loader produces, including the section-present-but-fields-absent case that
// exercises the zero-value default.
func TestTenantAdminConfig_YAMLRoundTrip(t *testing.T) {
	t.Run("fields absent falls back to defaults", func(t *testing.T) {
		var cfg Config
		require.NoError(t, yaml.Unmarshal([]byte("tenant_admin: {}\n"), &cfg))
		require.NotNil(t, cfg.TenantAdmin, "tenant_admin section must be parsed")
		assert.Equal(t, 720*time.Hour, cfg.TenantAdmin.GetDeleteHoldPeriod())
		assert.True(t, cfg.TenantAdmin.GetDeleteRequiresDualControl())
	})

	t.Run("section absent leaves nil receiver on defaults", func(t *testing.T) {
		var cfg Config
		require.NoError(t, yaml.Unmarshal([]byte("listen_addr: 0.0.0.0:8443\n"), &cfg))
		require.Nil(t, cfg.TenantAdmin)
		assert.Equal(t, 720*time.Hour, cfg.TenantAdmin.GetDeleteHoldPeriod())
		assert.True(t, cfg.TenantAdmin.GetDeleteRequiresDualControl())
	})

	t.Run("explicit values are parsed", func(t *testing.T) {
		var cfg Config
		require.NoError(t, yaml.Unmarshal([]byte(
			"tenant_admin:\n  delete_hold_period: 48h\n  delete_requires_dual_control: false\n"), &cfg))
		require.NotNil(t, cfg.TenantAdmin)
		assert.Equal(t, 48*time.Hour, cfg.TenantAdmin.GetDeleteHoldPeriod())
		assert.False(t, cfg.TenantAdmin.GetDeleteRequiresDualControl())
	})
}

// --- Issue #3713: WebAuthn relying-party configuration ---

// TestWebAuthnConfig_YAML verifies the webauthn: section parses into WebAuthnConfig.
func TestWebAuthnConfig_YAML(t *testing.T) {
	var cfg Config
	content := `
webauthn:
  rp_id: cfgms.example.com
  rp_display_name: "CFGMS Controller"
  rp_origins:
    - "https://cfgms.example.com"
    - "https://admin.cfgms.example.com"
`
	require.NoError(t, yaml.Unmarshal([]byte(content), &cfg))
	require.NotNil(t, cfg.WebAuthn)
	assert.Equal(t, "cfgms.example.com", cfg.WebAuthn.RPID)
	assert.Equal(t, "CFGMS Controller", cfg.WebAuthn.RPDisplayName)
	assert.Equal(t, []string{"https://cfgms.example.com", "https://admin.cfgms.example.com"}, cfg.WebAuthn.RPOrigins)
}

// TestWebAuthnConfig_Absent verifies that an omitted webauthn: section leaves
// cfg.WebAuthn nil — the passkey endpoints must stay at 503 (no silent default).
func TestWebAuthnConfig_Absent(t *testing.T) {
	var cfg Config
	require.NoError(t, yaml.Unmarshal([]byte("listen_addr: 0.0.0.0:8443\n"), &cfg))
	assert.Nil(t, cfg.WebAuthn)
	assert.NoError(t, cfg.ValidateWebAuthn())
}

// TestConfig_ValidateWebAuthn_NilIsValid verifies the zero-value Config (WebAuthn unset)
// is always a valid startup configuration — REQUIRED per Issue #3713 AC: an unset
// relying-party configuration must never be rejected and must never fall back to a
// local-development identifier.
func TestConfig_ValidateWebAuthn_NilIsValid(t *testing.T) {
	cfg := &Config{}
	assert.NoError(t, cfg.ValidateWebAuthn())
}

// TestConfig_ValidateWebAuthn_RejectsEmptyOrigins is a REQUIRED test (Issue #3713 AC):
// a configuration that sets rp_id but lists no origins must be rejected at startup.
func TestConfig_ValidateWebAuthn_RejectsEmptyOrigins(t *testing.T) {
	cfg := &Config{WebAuthn: &WebAuthnConfig{RPID: "cfgms.example.com"}}
	err := cfg.ValidateWebAuthn()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rp_origins must not be empty")
}

// TestConfig_ValidateWebAuthn_RejectsNonHTTPSOrigin is a REQUIRED test (Issue #3713 AC):
// a configuration listing a non-HTTPS origin must be rejected at startup.
func TestConfig_ValidateWebAuthn_RejectsNonHTTPSOrigin(t *testing.T) {
	cfg := &Config{WebAuthn: &WebAuthnConfig{
		RPID:      "cfgms.example.com",
		RPOrigins: []string{"http://cfgms.example.com"},
	}}
	err := cfg.ValidateWebAuthn()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must use https")
}

// TestConfig_ValidateWebAuthn_RejectsLoopbackOrigin guards against exactly the
// resolution the Issue #3713 amendment forbids: adding a loopback origin to make the
// two `cfg` CLI browser relays (stepup.go, webauthn.go) work again would make a
// plaintext loopback origin permanently valid for every passkey ceremony the
// controller ever runs. A bare http:// loopback origin must be rejected the same as
// any other non-HTTPS origin — there is no exception path here.
func TestConfig_ValidateWebAuthn_RejectsLoopbackOrigin(t *testing.T) {
	cfg := &Config{WebAuthn: &WebAuthnConfig{
		RPID:      "cfgms.example.com",
		RPOrigins: []string{"http://127.0.0.1"},
	}}
	err := cfg.ValidateWebAuthn()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must use https")
}

// TestConfig_ValidateWebAuthn_RejectsOriginsWithoutRPID verifies that a config
// listing origins without an rp_id is rejected rather than silently ignored.
func TestConfig_ValidateWebAuthn_RejectsOriginsWithoutRPID(t *testing.T) {
	cfg := &Config{WebAuthn: &WebAuthnConfig{
		RPOrigins: []string{"https://cfgms.example.com"},
	}}
	err := cfg.ValidateWebAuthn()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rp_id must be set")
}

// TestConfig_ValidateWebAuthn_AcceptsValidConfig verifies a well-formed relying-party
// configuration passes validation.
func TestConfig_ValidateWebAuthn_AcceptsValidConfig(t *testing.T) {
	cfg := &Config{WebAuthn: &WebAuthnConfig{
		RPID:          "cfgms.example.com",
		RPDisplayName: "CFGMS Controller",
		RPOrigins:     []string{"https://cfgms.example.com"},
	}}
	assert.NoError(t, cfg.ValidateWebAuthn())
}

// TestLoadWithPath_WebAuthnRejectsInsecureOriginAtStartup is a REQUIRED test
// (Issue #3713 AC): LoadWithPath must fail closed when the config file sets an
// insecure origin, so the controller never starts with a broken relying party.
func TestLoadWithPath_WebAuthnRejectsInsecureOriginAtStartup(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "controller.cfg")
	content := `
webauthn:
  rp_id: cfgms.example.com
  rp_origins:
    - "http://cfgms.example.com"
`
	require.NoError(t, os.WriteFile(configPath, []byte(content), 0600))

	_, err := LoadWithPath(configPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "must use https")
}

// TestLoadWithPath_WebAuthnRejectsEmptyOriginsAtStartup is a REQUIRED test
// (Issue #3713 AC): LoadWithPath must fail closed when rp_id is set with no origins.
func TestLoadWithPath_WebAuthnRejectsEmptyOriginsAtStartup(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "controller.cfg")
	content := `
webauthn:
  rp_id: cfgms.example.com
`
	require.NoError(t, os.WriteFile(configPath, []byte(content), 0600))

	_, err := LoadWithPath(configPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "rp_origins must not be empty")
}

// TestLoadWithPath_WebAuthnUnsetLeavesDefaultsUntouched is a REQUIRED test
// (Issue #3713 AC): a config file with no webauthn: section loads successfully with
// cfg.WebAuthn nil — never a local-development fallback identifier.
func TestLoadWithPath_WebAuthnUnsetLeavesDefaultsUntouched(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "controller.cfg")
	content := "listen_addr: \"127.0.0.1:8080\"\n"
	require.NoError(t, os.WriteFile(configPath, []byte(content), 0600))

	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)
	assert.Nil(t, cfg.WebAuthn)
}

// TestLoadWithPath_WebAuthnValidConfigLoads is a REQUIRED test (Issue #3713 AC): a
// representative production configuration with rp_id, rp_display_name, and an HTTPS
// origin list loads successfully.
func TestLoadWithPath_WebAuthnValidConfigLoads(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "controller.cfg")
	content := `
webauthn:
  rp_id: cfgms.example.com
  rp_display_name: "CFGMS Controller"
  rp_origins:
    - "https://cfgms.example.com"
`
	require.NoError(t, os.WriteFile(configPath, []byte(content), 0600))

	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)
	require.NotNil(t, cfg.WebAuthn)
	assert.Equal(t, "cfgms.example.com", cfg.WebAuthn.RPID)
	assert.Equal(t, "CFGMS Controller", cfg.WebAuthn.RPDisplayName)
	assert.Equal(t, []string{"https://cfgms.example.com"}, cfg.WebAuthn.RPOrigins)
}

// TestAuditSinkConfig_DefaultsToLocal is a REQUIRED test (Issue #4036 AC): a
// controller with no audit config section resolves to the "local" sink, so a
// basic deployment starts with zero extra infrastructure (ADR-033).
func TestAuditSinkConfig_DefaultsToLocal(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "controller.cfg")
	content := "listen_addr: \"127.0.0.1:8080\"\n"
	require.NoError(t, os.WriteFile(configPath, []byte(content), 0600))

	t.Setenv("CFGMS_AUDIT_SINK", "")

	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)
	assert.Nil(t, cfg.Audit, "an absent audit section must stay nil, not be materialised with a zero value")
	assert.Equal(t, AuditSinkLocal, cfg.Audit.ResolvedSink(),
		"an absent audit section must resolve to the local sink")
}

// TestAuditSinkConfig_YAMLExplicitWorm verifies that audit.sink: worm is parsed
// from YAML (Issue #4036, ADR-033).
func TestAuditSinkConfig_YAMLExplicitWorm(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "controller.cfg")
	content := `
audit:
  sink: worm
  worm:
    bucket: "cfgms-audit"
    region: "us-east-1"
`
	require.NoError(t, os.WriteFile(configPath, []byte(content), 0600))
	t.Setenv("CFGMS_AUDIT_SINK", "")

	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)
	require.NotNil(t, cfg.Audit, "audit.sink: worm must materialise the audit config section")
	assert.Equal(t, "worm", cfg.Audit.Sink)
	assert.Equal(t, AuditSinkWORM, cfg.Audit.ResolvedSink())
	require.NotNil(t, cfg.Audit.WORM)
	assert.Equal(t, "cfgms-audit", cfg.Audit.WORM["bucket"])
	assert.Equal(t, "us-east-1", cfg.Audit.WORM["region"])
}

// TestAuditSinkConfig_EnvVarOverride verifies that CFGMS_AUDIT_SINK overrides
// audit.sink, both materialising an absent section and overriding a YAML value
// (Issue #4036, ADR-033).
func TestAuditSinkConfig_EnvVarOverride(t *testing.T) {
	t.Setenv("CFGMS_AUDIT_SINK", "worm")

	cfg, err := Load()
	require.NoError(t, err)

	require.NotNil(t, cfg.Audit, "CFGMS_AUDIT_SINK must materialise the audit config section")
	assert.Equal(t, "worm", cfg.Audit.Sink)
	assert.Equal(t, AuditSinkWORM, cfg.Audit.ResolvedSink())
}

// TestAuditSinkConfig_EnvVarOverridesYAML verifies CFGMS_AUDIT_SINK takes
// precedence over a sink configured in the config file (Issue #4036, ADR-033).
func TestAuditSinkConfig_EnvVarOverridesYAML(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "controller.cfg")
	content := "audit:\n  sink: worm\n"
	require.NoError(t, os.WriteFile(configPath, []byte(content), 0600))

	t.Setenv("CFGMS_AUDIT_SINK", "local")

	cfg, err := LoadWithPath(configPath)
	require.NoError(t, err)
	require.NotNil(t, cfg.Audit)
	assert.Equal(t, "local", cfg.Audit.Sink,
		"CFGMS_AUDIT_SINK must override a config-file audit.sink value")
}

func TestTenantAdminConfig_GetBreakGlassRequiresSecondApprover(t *testing.T) {
	on, off := true, false
	tests := []struct {
		name string
		cfg  *TenantAdminConfig
		want bool
	}{
		{"nil config defaults false", nil, false},
		{"unset defaults false", &TenantAdminConfig{}, false},
		{"explicit true", &TenantAdminConfig{BreakGlassRequiresSecondApprover: &on}, true},
		{"explicit false", &TenantAdminConfig{BreakGlassRequiresSecondApprover: &off}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.cfg.GetBreakGlassRequiresSecondApprover())
		})
	}
}

// TestConfig_ValidateNotifications covers the notifications.email contract (Issue #4710).
func TestConfig_ValidateNotifications(t *testing.T) {
	valid := func() *EmailConfig {
		return &EmailConfig{Host: "smtp.acme-corp.example", From: "cfgms@acme-corp.example", CredentialSecretRef: "notifications.email.password"}
	}
	tests := []struct {
		name    string
		cfg     *NotificationsConfig
		wantErr string
	}{
		{"absent", nil, ""},
		{"empty email block", &NotificationsConfig{Email: &EmailConfig{}}, ""},
		{"valid defaults", &NotificationsConfig{Email: valid()}, ""},
		{"valid implicit_tls", &NotificationsConfig{Email: func() *EmailConfig { e := valid(); e.TLSMode = "implicit_tls"; return e }()}, ""},
		{"invalid tls_mode", &NotificationsConfig{Email: func() *EmailConfig { e := valid(); e.TLSMode = "plaintext"; return e }()}, "tls_mode"},
		{"missing from", &NotificationsConfig{Email: func() *EmailConfig { e := valid(); e.From = ""; return e }()}, "notifications.email.from"},
		{"missing password_secret_key", &NotificationsConfig{Email: func() *EmailConfig { e := valid(); e.CredentialSecretRef = ""; return e }()}, "password_secret_key"},
		{"unknown provider", &NotificationsConfig{Email: func() *EmailConfig { e := valid(); e.Provider = "carrier-pigeon"; return e }()}, "provider"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := (&Config{Notifications: tt.cfg}).ValidateNotifications()
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestEmailConfig_ConfiguredAndDefaults(t *testing.T) {
	var nilCfg *EmailConfig
	assert.False(t, nilCfg.Configured())
	assert.Equal(t, "starttls", nilCfg.EffectiveTLSMode())
	assert.Equal(t, "smtp", nilCfg.EmailProvider())
	assert.False(t, (&EmailConfig{Host: "h"}).Configured())
	assert.True(t, (&EmailConfig{Host: "h", From: "f@x.example", CredentialSecretRef: "k"}).Configured())
}

func moduleTrustKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(pub)
}

func TestModuleTrust_ParsesPublishersFromYAML(t *testing.T) {
	key := moduleTrustKey(t)
	var cfg Config
	require.NoError(t, yaml.Unmarshal([]byte("module_trust:\n  publishers:\n    - name: acme-corp\n      public_key: "+key+"\n"), &cfg))

	require.NoError(t, cfg.ValidateModuleTrust())
	ids, err := cfg.ModuleTrustPublishers()
	require.NoError(t, err)
	require.Len(t, ids, 1)
	assert.Equal(t, "acme-corp", ids[0].Name)
	assert.Len(t, ids[0].PublicKey, 32)
}

func TestModuleTrust_AbsentSectionIsValid(t *testing.T) {
	cfg := &Config{}
	require.NoError(t, cfg.ValidateModuleTrust())
	ids, err := cfg.ModuleTrustPublishers()
	require.NoError(t, err)
	assert.Empty(t, ids)
}

func TestModuleTrust_InvalidEntriesFailWithNamedErrors(t *testing.T) {
	good := moduleTrustKey(t)
	shortKey := base64.StdEncoding.EncodeToString(make([]byte, 16))
	zeroKey := base64.StdEncoding.EncodeToString(make([]byte, 32))

	cases := map[string]struct {
		publishers []ModuleTrustPublisher
		want       error
	}{
		"bad base64":      {[]ModuleTrustPublisher{{Name: "acme-corp", PublicKey: "!!not-base64!!"}}, ErrModuleTrustBadBase64},
		"wrong length":    {[]ModuleTrustPublisher{{Name: "acme-corp", PublicKey: shortKey}}, ErrModuleTrustBadKeyLength},
		"unusable key":    {[]ModuleTrustPublisher{{Name: "acme-corp", PublicKey: zeroKey}}, ErrModuleTrustUnusableKey},
		"empty name":      {[]ModuleTrustPublisher{{Name: "", PublicKey: good}}, ErrModuleTrustEmptyName},
		"duplicate name":  {[]ModuleTrustPublisher{{Name: "acme-corp", PublicKey: good}, {Name: "acme-corp", PublicKey: moduleTrustKey(t)}}, ErrModuleTrustDuplicateName},
		"reserved cfgms":  {[]ModuleTrustPublisher{{Name: "cfgms", PublicKey: good}}, ErrModuleTrustReservedName},
		"reserved casing": {[]ModuleTrustPublisher{{Name: "CFGMS", PublicKey: good}}, ErrModuleTrustReservedName},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := &Config{ModuleTrust: &ModuleTrustConfig{Publishers: tc.publishers}}
			err := cfg.ValidateModuleTrust()
			require.Error(t, err)
			assert.ErrorIs(t, err, tc.want)
		})
	}
}

func TestModuleSources_BadBaseFailsValidation(t *testing.T) {
	for _, base := range []string{"", "http://git.acme-corp.example/m", "file:///srv/repos", "git.acme-corp.example:m", "https://user:pw@git.acme-corp.example/m"} {
		cfg := &Config{ModuleSources: map[string]ModuleSourceConfig{"acme-corp": {Type: "git", Base: base}}}
		err := cfg.ValidateModuleTrust()
		require.Error(t, err, base)
		assert.ErrorIs(t, err, ErrModuleSourceBadBase, base)
	}
	ok := &Config{ModuleSources: map[string]ModuleSourceConfig{"acme-corp": {Type: "git", Base: "https://git.acme-corp.example/m"}}}
	require.NoError(t, ok.ValidateModuleTrust())
}

// --- Issue #6140: webauthn.allow_software_authenticators ---

func TestWebAuthnConfig_AllowSoftwareAuthenticators_YAML(t *testing.T) {
	var cfg Config
	content := `
webauthn:
  rp_id: cfgms.example.com
  rp_origins:
    - "https://cfgms.example.com"
  allow_software_authenticators:
    tenants:
      - msp-a
      - client-2
`
	require.NoError(t, yaml.Unmarshal([]byte(content), &cfg))
	assert.Equal(t, []string{"msp-a", "client-2"}, cfg.SoftwareAuthenticatorTenants())
	assert.NoError(t, cfg.ValidateWebAuthn())
}

func TestWebAuthnConfig_AllowSoftwareAuthenticators_DefaultsToEmpty(t *testing.T) {
	var cfg Config
	require.NoError(t, yaml.Unmarshal([]byte("webauthn:\n  rp_id: cfgms.example.com\n  rp_origins: [\"https://cfgms.example.com\"]\n"), &cfg))
	assert.Empty(t, cfg.SoftwareAuthenticatorTenants())
	assert.NoError(t, cfg.ValidateWebAuthn())

	assert.Empty(t, (&Config{}).SoftwareAuthenticatorTenants(), "no webauthn block")
	assert.Empty(t, (*Config)(nil).SoftwareAuthenticatorTenants(), "nil config")
}

// --- Issue #6225: webauthn.allow_software_authenticators.root_agent_accounts ---

func TestWebAuthnConfig_RootAgentAccounts(t *testing.T) {
	const head = "webauthn:\n  rp_id: cfgms.example.com\n  rp_origins: [\"https://cfgms.example.com\"]\n"
	tests := []struct {
		name string
		yaml string
		want bool
	}{
		{"on", head + "  allow_software_authenticators:\n    root_agent_accounts: true\n", true},
		{"explicit off", head + "  allow_software_authenticators:\n    root_agent_accounts: false\n", false},
		{"block with only tenants", head + "  allow_software_authenticators:\n    tenants: [msp-a]\n", false},
		{"block absent", head, false},
		{"tenants and setting", head + "  allow_software_authenticators:\n    tenants: [msp-a]\n    root_agent_accounts: true\n", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cfg Config
			require.NoError(t, yaml.Unmarshal([]byte(tt.yaml), &cfg))
			assert.Equal(t, tt.want, cfg.SoftwareAuthenticatorRootAgentAccounts())
			assert.NoError(t, cfg.ValidateWebAuthn())
		})
	}

	var both Config
	require.NoError(t, yaml.Unmarshal([]byte(head+"  allow_software_authenticators:\n    tenants: [msp-a]\n    root_agent_accounts: true\n"), &both))
	assert.Equal(t, []string{"msp-a"}, both.SoftwareAuthenticatorTenants(), "the tenant list is parsed next to the setting")
}

func TestWebAuthnConfig_RootAgentAccounts_NilSafe(t *testing.T) {
	assert.False(t, (*Config)(nil).SoftwareAuthenticatorRootAgentAccounts(), "nil config")
	assert.False(t, (&Config{}).SoftwareAuthenticatorRootAgentAccounts(), "no webauthn block")
	assert.False(t, (&Config{WebAuthn: &WebAuthnConfig{}}).SoftwareAuthenticatorRootAgentAccounts(), "no allow block")
}

// --- Issue #7215: webauthn.allow_software_authenticators.root_agent_x509_operator_proof ---

// [REQUIRED TEST] the setting is off by default and the YAML key sets it; it is independent
// of root_agent_accounts.
func TestWebAuthnConfig_RootAgentX509OperatorProof(t *testing.T) {
	const head = "webauthn:\n  rp_id: cfgms.example.com\n  rp_origins: [\"https://cfgms.example.com\"]\n"
	tests := []struct {
		name string
		yaml string
		want bool
	}{
		{"on", head + "  allow_software_authenticators:\n    root_agent_x509_operator_proof: true\n", true},
		{"explicit off", head + "  allow_software_authenticators:\n    root_agent_x509_operator_proof: false\n", false},
		{"block with only root_agent_accounts", head + "  allow_software_authenticators:\n    root_agent_accounts: true\n", false},
		{"block absent", head, false},
		{"no webauthn block", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cfg Config
			require.NoError(t, yaml.Unmarshal([]byte(tt.yaml), &cfg))
			assert.Equal(t, tt.want, cfg.SoftwareAuthenticatorRootAgentX509OperatorProof())
			assert.NoError(t, cfg.ValidateWebAuthn())
		})
	}

	var both Config
	require.NoError(t, yaml.Unmarshal([]byte(head+"  allow_software_authenticators:\n    root_agent_accounts: true\n    root_agent_x509_operator_proof: true\n"), &both))
	assert.True(t, both.SoftwareAuthenticatorRootAgentAccounts(), "root_agent_accounts is parsed next to the setting")
	assert.True(t, both.SoftwareAuthenticatorRootAgentX509OperatorProof())

	assert.False(t, (*Config)(nil).SoftwareAuthenticatorRootAgentX509OperatorProof(), "nil config")
	assert.False(t, (&Config{}).SoftwareAuthenticatorRootAgentX509OperatorProof(), "no webauthn block")
	assert.False(t, (&Config{WebAuthn: &WebAuthnConfig{}}).SoftwareAuthenticatorRootAgentX509OperatorProof(), "no allow block")
}

func TestWebAuthnConfig_RootAgentAccounts_ValidatesWithoutRPID(t *testing.T) {
	// allow_software_authenticators validation runs even with no rp_id.
	var cfg Config
	require.NoError(t, yaml.Unmarshal([]byte("webauthn:\n  allow_software_authenticators:\n    root_agent_accounts: true\n"), &cfg))
	assert.True(t, cfg.SoftwareAuthenticatorRootAgentAccounts())
	assert.NoError(t, cfg.ValidateWebAuthn())
}

func TestConfig_ValidateWebAuthn_SoftwareAuthenticatorTenants(t *testing.T) {
	build := func(tenants []string) *Config {
		return &Config{WebAuthn: &WebAuthnConfig{
			AllowSoftwareAuthenticators: &AllowSoftwareAuthenticatorsConfig{Tenants: tenants},
		}}
	}

	t.Run("empty list is valid and means off", func(t *testing.T) {
		assert.NoError(t, build(nil).ValidateWebAuthn())
		assert.NoError(t, build([]string{}).ValidateWebAuthn())
		assert.NoError(t, (&Config{WebAuthn: &WebAuthnConfig{AllowSoftwareAuthenticators: &AllowSoftwareAuthenticatorsConfig{}}}).ValidateWebAuthn())
	})
	t.Run("valid list", func(t *testing.T) {
		assert.NoError(t, build([]string{"msp-a", "client-1"}).ValidateWebAuthn())
	})
	for name, tenants := range map[string][]string{
		"empty entry":              {"msp-a", ""},
		"whitespace entry":         {"   "},
		"tab entry":                {"\t"},
		"entry with padding":       {" msp-a"},
		"entry with trailing pad":  {"msp-a "},
		"blank entry among others": {"msp-a", "client-1", " "},
	} {
		t.Run(name, func(t *testing.T) {
			err := build(tenants).ValidateWebAuthn()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "webauthn.allow_software_authenticators.tenants")
		})
	}
	t.Run("validated without a relying party", func(t *testing.T) {
		// rp_id unset must not skip the list: an invalid list is a startup error.
		cfg := build([]string{""})
		assert.Empty(t, cfg.WebAuthn.RPID)
		assert.Error(t, cfg.ValidateWebAuthn())
	})
}

func TestLoadWithPath_RejectsInvalidSoftwareAuthenticatorTenants(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "controller.cfg")
	require.NoError(t, os.WriteFile(path, []byte("listen_addr: 127.0.0.1:8443\nwebauthn:\n  allow_software_authenticators:\n    tenants: [\"\"]\n"), 0o600))
	_, err := LoadWithPath(path)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "allow_software_authenticators")
}

// --- Issue #6227: webauthn.allow_software_authenticators.root_agent_tpm_roots ---

func TestWebAuthnConfig_RootAgentTPMRoots(t *testing.T) {
	const head = "webauthn:\n  rp_id: cfgms.example.com\n  rp_origins: [\"https://cfgms.example.com\"]\n"

	t.Run("parses a list of PEM file paths", func(t *testing.T) {
		var cfg Config
		require.NoError(t, yaml.Unmarshal([]byte(head+"  allow_software_authenticators:\n    root_agent_accounts: true\n    root_agent_tpm_roots:\n      - /etc/cfgms/tpm/vendor-a-root.pem\n      - /etc/cfgms/tpm/vendor-a-intermediate.pem\n"), &cfg))
		assert.Equal(t, []string{"/etc/cfgms/tpm/vendor-a-root.pem", "/etc/cfgms/tpm/vendor-a-intermediate.pem"}, cfg.SoftwareAuthenticatorRootAgentTPMRoots())
		assert.True(t, cfg.SoftwareAuthenticatorRootAgentAccounts(), "parsed next to the setting")
		assert.NoError(t, cfg.ValidateWebAuthn())
	})

	t.Run("defaults to empty", func(t *testing.T) {
		for name, content := range map[string]string{
			"block absent":     head,
			"block without it": head + "  allow_software_authenticators:\n    tenants: [msp-a]\n",
			"explicit empty":   head + "  allow_software_authenticators:\n    root_agent_tpm_roots: []\n",
		} {
			var cfg Config
			require.NoError(t, yaml.Unmarshal([]byte(content), &cfg), name)
			assert.Empty(t, cfg.SoftwareAuthenticatorRootAgentTPMRoots(), name)
		}
	})

	t.Run("the accessor is nil-safe", func(t *testing.T) {
		assert.Nil(t, (*Config)(nil).SoftwareAuthenticatorRootAgentTPMRoots(), "nil config")
		assert.Nil(t, (&Config{}).SoftwareAuthenticatorRootAgentTPMRoots(), "no webauthn block")
		assert.Nil(t, (&Config{WebAuthn: &WebAuthnConfig{}}).SoftwareAuthenticatorRootAgentTPMRoots(), "no allow block")
	})
}

func TestTransportConfig_ResolveAdvertisedAddress(t *testing.T) {
	t.Run("external address beats env var", func(t *testing.T) {
		t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "env.example")
		tc := &TransportConfig{ListenAddr: "0.0.0.0:4433", ExternalAddress: "cfg.example"}
		addr, err := tc.ResolveAdvertisedAddress()
		require.NoError(t, err)
		assert.Equal(t, "cfg.example:4433", addr)
	})
	t.Run("env var used when config value empty", func(t *testing.T) {
		t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "env.example")
		tc := &TransportConfig{ListenAddr: "0.0.0.0:4433"}
		addr, err := tc.ResolveAdvertisedAddress()
		require.NoError(t, err)
		assert.Equal(t, "env.example:4433", addr)
	})
	t.Run("nil receiver and empty listen address default to localhost", func(t *testing.T) {
		t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "")
		var nilCfg *TransportConfig
		addr, err := nilCfg.ResolveAdvertisedAddress()
		require.NoError(t, err)
		assert.Equal(t, "localhost:4433", addr)
		addr, err = (&TransportConfig{}).ResolveAdvertisedAddress()
		require.NoError(t, err)
		assert.Equal(t, "localhost:4433", addr)
	})
}

// wildcardListenAddrs are the ways to write a bind on every interface.
var wildcardListenAddrs = []string{
	"0.0.0.0:4433",
	"[::]:4433",
	":4433",
	"[0:0:0:0:0:0:0:0]:4433",
	"[::ffff:0.0.0.0]:4433",
	"[::%eth0]:4433",
}

func TestTransportConfig_ResolveAdvertisedAddress_WildcardBindUsesExternalAddress(t *testing.T) {
	externals := map[string]string{
		"cfg.example":       "cfg.example:4433",
		"192.0.2.10":        "192.0.2.10:4433",
		"2001:db8::10":      "[2001:db8::10]:4433",
		"[2001:db8::10]":    "[2001:db8::10]:4433",
		"  2001:db8::10\t ": "[2001:db8::10]:4433",
	}
	for _, listen := range wildcardListenAddrs {
		for external, want := range externals {
			t.Run(listen+" config "+external, func(t *testing.T) {
				t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "env.example")
				addr, err := (&TransportConfig{ListenAddr: listen, ExternalAddress: external}).ResolveAdvertisedAddress()
				require.NoError(t, err)
				assert.Equal(t, want, addr)
			})
			t.Run(listen+" env "+external, func(t *testing.T) {
				t.Setenv("CFGMS_EXTERNAL_HOSTNAME", external)
				addr, err := (&TransportConfig{ListenAddr: listen}).ResolveAdvertisedAddress()
				require.NoError(t, err)
				assert.Equal(t, want, addr)
			})
		}
	}
}

func TestTransportConfig_ResolveAdvertisedAddress_WildcardBindRefused(t *testing.T) {
	requireRefused := func(t *testing.T, tc *TransportConfig, reason string) {
		t.Helper()
		addr, err := tc.ResolveAdvertisedAddress()
		require.Error(t, err)
		assert.Empty(t, addr)
		assert.Contains(t, err.Error(), strconv.Quote(tc.ListenAddr), "the error names the configured listen address")
		assert.Contains(t, err.Error(), reason)
	}
	for _, listen := range wildcardListenAddrs {
		for _, external := range []string{"", "  "} {
			t.Run(fmt.Sprintf("%s external %q", listen, external), func(t *testing.T) {
				t.Setenv("CFGMS_EXTERNAL_HOSTNAME", external)
				tc := &TransportConfig{ListenAddr: listen, ExternalAddress: external}
				requireRefused(t, tc, "no external address is configured")
				requireRefused(t, tc, "transport.external_address")
				requireRefused(t, tc, "CFGMS_EXTERNAL_HOSTNAME")
			})
		}
		for _, external := range []string{"0.0.0.0", "::", "[::]"} {
			t.Run(listen+" wildcard external "+external, func(t *testing.T) {
				t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "")
				requireRefused(t, &TransportConfig{ListenAddr: listen, ExternalAddress: external}, "is a wildcard")
				t.Setenv("CFGMS_EXTERNAL_HOSTNAME", external)
				requireRefused(t, &TransportConfig{ListenAddr: listen}, "is a wildcard")
			})
		}
		for _, external := range []string{
			"ctrl.example:4433", "192.0.2.10:4433", "[2001:db8::10]:4433", "https://ctrl.example",
			"0.0.0.0:4433", "[::]:4433", ":4433",
		} {
			t.Run(listen+" external with a port "+external, func(t *testing.T) {
				t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "")
				tc := &TransportConfig{ListenAddr: listen, ExternalAddress: external}
				requireRefused(t, tc, "without a port")
				requireRefused(t, tc, strconv.Quote(external))
				t.Setenv("CFGMS_EXTERNAL_HOSTNAME", external)
				requireRefused(t, &TransportConfig{ListenAddr: listen}, "without a port")
			})
		}
	}
	for _, listen := range []string{"0.0.0.0", "0.0.0.0:", "::", "[::]", "[::]:", ":"} {
		t.Run("no port "+listen, func(t *testing.T) {
			t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "env.example")
			requireRefused(t, &TransportConfig{ListenAddr: listen}, "has no port")
		})
	}
}

// Only the external address in use counts.
func TestTransportConfig_ResolveAdvertisedAddress_UnusedEnvValueIsNotChecked(t *testing.T) {
	t.Setenv("CFGMS_EXTERNAL_HOSTNAME", "env.example:4433")
	addr, err := (&TransportConfig{ListenAddr: "[::]:4433", ExternalAddress: "cfg.example"}).ResolveAdvertisedAddress()
	require.NoError(t, err)
	assert.Equal(t, "cfg.example:4433", addr)
}

func TestTransportConfig_ResolveAdvertisedAddress_SpecificBindUnchanged(t *testing.T) {
	for _, listen := range []string{"192.168.1.10:4433", "[2001:db8::20]:4433", "[::1]:4433", "ctrl.example:4433"} {
		for _, external := range []string{"", "cfg.example", "0.0.0.0", "cfg.example:4433"} {
			t.Run(fmt.Sprintf("%s external %q", listen, external), func(t *testing.T) {
				t.Setenv("CFGMS_EXTERNAL_HOSTNAME", external)
				addr, err := (&TransportConfig{ListenAddr: listen, ExternalAddress: external}).ResolveAdvertisedAddress()
				require.NoError(t, err)
				assert.Equal(t, listen, addr)
			})
		}
	}
}

func TestNormalizeExternalAddress(t *testing.T) {
	for in, want := range map[string]string{
		"":                    "",
		" ctrl.example ":      "ctrl.example",
		"192.0.2.10":          "192.0.2.10",
		"2001:db8::10":        "2001:db8::10",
		" [2001:db8::10] ":    "2001:db8::10",
		"[ctrl.example]":      "[ctrl.example]",
		"[2001:db8::10":       "[2001:db8::10",
		"[2001:db8::10]:4433": "[2001:db8::10]:4433",
	} {
		assert.Equal(t, want, NormalizeExternalAddress(in), "input %q", in)
	}
}

func TestStewardBinaryDownloadMaxConcurrent(t *testing.T) {
	assert.Equal(t, 256, DefaultStewardBinaryDownloadMaxConcurrent)
	assert.Equal(t, DefaultStewardBinaryDownloadMaxConcurrent, (*StewardBinaryDownloadConfig)(nil).GetMaxConcurrent())

	const head = "listen_addr: 127.0.0.1:8443\n"
	tests := []struct {
		name    string
		yaml    string
		want    int
		wantErr bool
	}{
		{name: "block absent", yaml: head, want: 256},
		{name: "block present without max_concurrent", yaml: head + "steward_binary_download:\n  other: ignored\n", want: 256},
		{name: "block present and empty", yaml: head + "steward_binary_download: {}\n", want: 256},
		{name: "minimum 1", yaml: head + "steward_binary_download:\n  max_concurrent: 1\n", want: 1},
		{name: "raised to 500", yaml: head + "steward_binary_download:\n  max_concurrent: 500\n", want: 500},
		{name: "zero refused", yaml: head + "steward_binary_download:\n  max_concurrent: 0\n", wantErr: true},
		{name: "negative refused", yaml: head + "steward_binary_download:\n  max_concurrent: -1\n", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "controller.cfg")
			require.NoError(t, os.WriteFile(path, []byte(tt.yaml), 0o600))
			cfg, err := LoadWithPath(path)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "steward_binary_download.max_concurrent")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, cfg.StewardBinaryDownload.GetMaxConcurrent())
		})
	}
}
