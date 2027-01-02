// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package config

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/security"
	"github.com/cfgis/cfgms/pkg/testutil"
	"github.com/cfgis/cfgms/pkg/testutil/logcapture"
)

func TestLoadConfiguration(t *testing.T) {
	tests := []struct {
		name              string
		setupFunc         func(t *testing.T) (string, func())
		expectedID        string
		expectedResources int
		wantErr           bool
	}{
		{
			name: "valid configuration file",
			setupFunc: func(t *testing.T) (string, func()) {
				tempDir := t.TempDir()
				configFile := filepath.Join(tempDir, "test.cfg")

				configData := `steward:
  id: test-steward
  logging:
    level: debug
  error_handling:
    module_load_failure: continue
    resource_failure: warn
    configuration_error: fail

resources:
  - name: test-directory
    module: directory
    config:
      path: /tmp/test
      permissions: 755
  - name: test-file
    module: file
    config:
      path: /tmp/test.txt
      content: "test content"
`
				require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))
				return configFile, func() {}
			},
			expectedID:        "test-steward",
			expectedResources: 2,
			wantErr:           false,
		},
		{
			name: "configuration with defaults applied",
			setupFunc: func(t *testing.T) (string, func()) {
				tempDir := t.TempDir()
				configFile := filepath.Join(tempDir, "minimal.cfg")

				configData := `steward:
  id: minimal-steward

resources:
  - name: test-resource
    module: test-module
    config:
      key: value
`
				require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))
				return configFile, func() {}
			},
			expectedID:        "minimal-steward",
			expectedResources: 1,
			wantErr:           false,
		},
		{
			name: "invalid YAML",
			setupFunc: func(t *testing.T) (string, func()) {
				tempDir := t.TempDir()
				configFile := filepath.Join(tempDir, "invalid.cfg")

				configData := `invalid: yaml: content: [unclosed`
				require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))
				return configFile, func() {}
			},
			wantErr: true,
		},
		{
			name: "non-existent file",
			setupFunc: func(t *testing.T) (string, func()) {
				return "/non/existent/file.cfg", func() {}
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			configPath, cleanup := tt.setupFunc(t)
			defer cleanup()

			config, err := LoadConfiguration(configPath)

			if tt.wantErr {
				assert.Error(t, err)
				return
			}

			assert.NoError(t, err)
			assert.Equal(t, tt.expectedID, config.Steward.ID)
			assert.Len(t, config.Resources, tt.expectedResources)
		})
	}
}

func TestValidateConfiguration(t *testing.T) {
	tests := []struct {
		name    string
		config  StewardConfig
		wantErr bool
	}{
		{
			name: "valid configuration",
			config: StewardConfig{
				Steward: StewardSettings{
					ID: "test-steward",
					Logging: LoggingConfig{
						Level: "info",
					},
				},
				Resources: []ResourceConfig{
					{
						Name:   "test-resource",
						Module: "test-module",
						Config: map[string]interface{}{"key": "value"},
					},
				},
			},
			wantErr: false,
		},
		{
			name: "missing steward ID",
			config: StewardConfig{
				Steward: StewardSettings{
					Logging: LoggingConfig{Level: "info"},
				},
			},
			wantErr: true,
		},
		{
			name: "invalid log level",
			config: StewardConfig{
				Steward: StewardSettings{
					ID:      "test-steward",
					Logging: LoggingConfig{Level: "invalid"},
				},
			},
			wantErr: true,
		},
		{
			// An uploaded config that omits the logging section is valid:
			// applyDefaults supplies "info". The controller validates uploaded
			// configs before applying defaults, so an empty level must not be
			// rejected — fleet-config.yaml omits it.
			name: "empty log level is valid (default applies)",
			config: StewardConfig{
				Steward: StewardSettings{
					ID: "test-steward",
				},
			},
			wantErr: false,
		},
		{
			name: "resource missing name",
			config: StewardConfig{
				Steward: StewardSettings{
					ID:      "test-steward",
					Logging: LoggingConfig{Level: "info"},
				},
				Resources: []ResourceConfig{
					{
						Module: "test-module",
						Config: map[string]interface{}{"key": "value"},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "resource missing module",
			config: StewardConfig{
				Steward: StewardSettings{
					ID:      "test-steward",
					Logging: LoggingConfig{Level: "info"},
				},
				Resources: []ResourceConfig{
					{
						Name:   "test-resource",
						Config: map[string]interface{}{"key": "value"},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "duplicate resource names",
			config: StewardConfig{
				Steward: StewardSettings{
					ID:      "test-steward",
					Logging: LoggingConfig{Level: "info"},
				},
				Resources: []ResourceConfig{
					{
						Name:   "duplicate",
						Module: "test-module",
						Config: map[string]interface{}{"key": "value"},
					},
					{
						Name:   "duplicate",
						Module: "other-module",
						Config: map[string]interface{}{"key": "value"},
					},
				},
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateConfiguration(tt.config)

			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestGetConfiguredModules(t *testing.T) {
	config := StewardConfig{
		Resources: []ResourceConfig{
			{Name: "resource1", Module: "directory"},
			{Name: "resource2", Module: "file"},
			{Name: "resource3", Module: "directory"}, // duplicate module
			{Name: "resource4", Module: "firewall"},
		},
	}

	modules := GetConfiguredModules(config)

	assert.Len(t, modules, 3) // directory, file, firewall (directory not duplicated)
	assert.Contains(t, modules, "directory")
	assert.Contains(t, modules, "file")
	assert.Contains(t, modules, "firewall")
}

func TestApplyDefaults(t *testing.T) {
	config := StewardConfig{
		Steward: StewardSettings{
			ID: "test-steward",
		},
	}

	applyDefaults(&config)

	assert.Equal(t, "info", config.Steward.Logging.Level)
	assert.Equal(t, ActionContinue, config.Steward.ErrorHandling.ModuleLoadFailure)
	assert.Equal(t, ActionWarn, config.Steward.ErrorHandling.ResourceFailure)
	assert.Equal(t, ActionFail, config.Steward.ErrorHandling.ConfigurationError)
	assert.Equal(t, 24*time.Hour, config.Steward.RegistrationPollTimeout,
		"default RegistrationPollTimeout must be 24h (Issue #1899)")
}

func TestGetConfigSearchPaths(t *testing.T) {
	paths := getConfigSearchPaths()

	// Should always have at least one path
	assert.NotEmpty(t, paths)

	// First path should be current working directory
	cwd, err := os.Getwd()
	require.NoError(t, err)

	hostname, err := os.Hostname()
	require.NoError(t, err)

	expectedFirst := filepath.Join(cwd, hostname+".cfg")
	assert.Equal(t, expectedFirst, paths[0])
}

func TestEnvironmentVariableExpansion(t *testing.T) {
	tests := []struct {
		name           string
		configContent  string
		envVars        map[string]string
		expectedID     string
		expectedLogDir string
		wantErr        bool
	}{
		{
			name: "expand env var with default",
			configContent: `steward:
  id: ${TEST_STEWARD_ID:-default-steward}
  logging:
    level: info

resources:
  - name: test-resource
    module: test-module
    config:
      path: ${TEST_PATH:-/tmp/default}
`,
			envVars:    map[string]string{}, // no env vars set
			expectedID: "default-steward",
			wantErr:    false,
		},
		{
			name: "expand env var when set",
			configContent: `steward:
  id: ${TEST_STEWARD_ID:-default-steward}
  logging:
    level: info

resources:
  - name: test-resource
    module: test-module
    config:
      path: /tmp/test
`,
			envVars:    map[string]string{"TEST_STEWARD_ID": "custom-steward"},
			expectedID: "custom-steward",
			wantErr:    false,
		},
		{
			name: "fail on missing env var without default",
			configContent: `steward:
  id: ${MISSING_VAR}
  logging:
    level: info

resources:
  - name: test-resource
    module: test-module
    config:
      path: /tmp/test
`,
			envVars: map[string]string{},
			wantErr: true, // Should fail because MISSING_VAR is not set and has no default
		},
		{
			name: "pass when env var without default is set",
			configContent: `steward:
  id: ${REQUIRED_VAR}
  logging:
    level: info

resources:
  - name: test-resource
    module: test-module
    config:
      path: /tmp/test
`,
			envVars:    map[string]string{"REQUIRED_VAR": "required-steward"},
			expectedID: "required-steward",
			wantErr:    false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Set up environment variables
			for k, v := range tt.envVars {
				t.Setenv(k, v)
			}

			// Create temporary config file
			tempDir := t.TempDir()
			configFile := filepath.Join(tempDir, "test.cfg")
			require.NoError(t, os.WriteFile(configFile, []byte(tt.configContent), 0644))

			// Load configuration
			config, err := LoadConfiguration(configFile)

			if tt.wantErr {
				assert.Error(t, err)
				return
			}

			assert.NoError(t, err)
			assert.Equal(t, tt.expectedID, config.Steward.ID)
		})
	}
}

func TestValidateEnvVars(t *testing.T) {
	tests := []struct {
		name    string
		content string
		envVars map[string]string
		wantErr bool
	}{
		{
			name:    "no env vars",
			content: "key: value",
			envVars: map[string]string{},
			wantErr: false,
		},
		{
			name:    "env var with default - no validation needed",
			content: "key: ${VAR:-default}",
			envVars: map[string]string{},
			wantErr: false, // ${VAR:-default} pattern doesn't trigger validation
		},
		{
			name:    "env var without default - not set",
			content: "key: ${MISSING_VAR}",
			envVars: map[string]string{},
			wantErr: true,
		},
		{
			name:    "env var without default - is set",
			content: "key: ${SET_VAR}",
			envVars: map[string]string{"SET_VAR": "value"},
			wantErr: false,
		},
		{
			name:    "multiple env vars - all set",
			content: "key1: ${VAR1}\nkey2: ${VAR2}",
			envVars: map[string]string{"VAR1": "val1", "VAR2": "val2"},
			wantErr: false,
		},
		{
			name:    "multiple env vars - one missing",
			content: "key1: ${VAR1}\nkey2: ${VAR2}",
			envVars: map[string]string{"VAR1": "val1"},
			wantErr: true,
		},
		{
			name:    "mixed env vars with and without defaults",
			content: "key1: ${VAR1:-default}\nkey2: ${VAR2}",
			envVars: map[string]string{"VAR2": "val2"},
			wantErr: false, // VAR1 has default, VAR2 is set
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Set up environment variables
			for k, v := range tt.envVars {
				t.Setenv(k, v)
			}

			err := validateEnvVars(tt.content)

			if tt.wantErr {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), "missing required environment variables")
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestConvergeIntervalDefault(t *testing.T) {
	cfg := StewardConfig{
		Steward: StewardSettings{
			ID: "test-steward",
		},
	}
	applyDefaults(&cfg)
	assert.Equal(t, "30m", cfg.Steward.ConvergeInterval)
}

func TestConvergeIntervalValidation(t *testing.T) {
	tests := []struct {
		name     string
		interval string
		wantErr  bool
	}{
		{"valid 30m", "30m", false},
		{"valid 5m", "5m", false},
		{"valid 1h", "1h", false},
		{"valid 45s", "45s", false},
		{"invalid string", "invalid", true},
		{"zero duration", "0s", true},
		{"negative duration", "-5m", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := StewardConfig{
				Steward: StewardSettings{
					ID:               "test-steward",
					Logging:          LoggingConfig{Level: "info"},
					ConvergeInterval: tt.interval,
				},
			}
			err := ValidateConfiguration(cfg)
			if tt.wantErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestGetConvergeInterval(t *testing.T) {
	tests := []struct {
		name     string
		interval string
		expected time.Duration
	}{
		{"30m returns 30 minutes", "30m", 30 * time.Minute},
		{"5m returns 5 minutes", "5m", 5 * time.Minute},
		{"1h returns 1 hour", "1h", time.Hour},
		{"empty falls back to default", "", 30 * time.Minute},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := StewardConfig{
				Steward: StewardSettings{
					ConvergeInterval: tt.interval,
				},
			}
			assert.Equal(t, tt.expected, GetConvergeInterval(cfg))
		})
	}
}

func TestConvergeIntervalInConfigFile(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	configData := `steward:
  id: test-steward
  converge_interval: 15m

resources:
  - name: test-resource
    module: test-module
    config:
      key: value
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	cfg, err := LoadConfiguration(configFile)
	require.NoError(t, err)
	assert.Equal(t, "15m", cfg.Steward.ConvergeInterval)
	assert.Equal(t, 15*time.Minute, GetConvergeInterval(cfg))
}

// --- ScriptSigningConfig tests ---

func TestValidateScriptSigningConfig(t *testing.T) {
	tests := []struct {
		name    string
		cfg     ScriptSigningConfig
		wantErr bool
		errMsg  string
	}{
		{
			name:    "empty config is valid (no signing)",
			cfg:     ScriptSigningConfig{},
			wantErr: false,
		},
		{
			name: "none policy with no trust mode is valid",
			cfg: ScriptSigningConfig{
				Policy: ScriptSigningPolicyNone,
			},
			wantErr: false,
		},
		{
			name: "optional policy with any_valid trust mode is valid",
			cfg: ScriptSigningConfig{
				Policy:    ScriptSigningPolicyOptional,
				TrustMode: TrustModeAnyValid,
			},
			wantErr: false,
		},
		{
			name: "required policy with trusted_keys and non-empty key list is valid",
			cfg: ScriptSigningConfig{
				Policy:    ScriptSigningPolicyRequired,
				TrustMode: TrustModeTrustedKeys,
				TrustedKeys: []TrustedKeyRef{
					{Name: "corp-signing-key", Thumbprint: "abc123"},
				},
			},
			wantErr: false,
		},
		{
			name: "trusted_keys mode with empty key list is invalid",
			cfg: ScriptSigningConfig{
				Policy:      ScriptSigningPolicyRequired,
				TrustMode:   TrustModeTrustedKeys,
				TrustedKeys: []TrustedKeyRef{},
			},
			wantErr: true,
			errMsg:  "trusted_keys",
		},
		{
			name: "trusted_keys_and_public mode with keys and AllowPublicCA is valid",
			cfg: ScriptSigningConfig{
				Policy:    ScriptSigningPolicyRequired,
				TrustMode: TrustModeTrustedKeysAndPublic,
				TrustedKeys: []TrustedKeyRef{
					{Name: "corp-signing-key", Thumbprint: "abc123"},
				},
				AllowPublicCA: true,
			},
			wantErr: false,
		},
		{
			name: "trusted_keys_and_public mode with empty key list is invalid",
			cfg: ScriptSigningConfig{
				Policy:        ScriptSigningPolicyRequired,
				TrustMode:     TrustModeTrustedKeysAndPublic,
				TrustedKeys:   []TrustedKeyRef{},
				AllowPublicCA: true,
			},
			wantErr: true,
			errMsg:  "trusted_keys",
		},
		{
			name: "invalid policy value is rejected",
			cfg: ScriptSigningConfig{
				Policy: ScriptSigningPolicy("bogus"),
			},
			wantErr: true,
			errMsg:  "invalid",
		},
		{
			name: "invalid trust mode value is rejected",
			cfg: ScriptSigningConfig{
				Policy:    ScriptSigningPolicyRequired,
				TrustMode: ScriptTrustMode("bogus"),
			},
			wantErr: true,
			errMsg:  "invalid",
		},
		{
			name: "key ref with neither thumbprint nor public_key_ref is invalid",
			cfg: ScriptSigningConfig{
				Policy:    ScriptSigningPolicyRequired,
				TrustMode: TrustModeTrustedKeys,
				TrustedKeys: []TrustedKeyRef{
					{Name: "incomplete-key"},
				},
			},
			wantErr: true,
			errMsg:  "thumbprint or public_key_ref",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateScriptSigningConfig(tt.cfg)
			if tt.wantErr {
				require.Error(t, err)
				if tt.errMsg != "" {
					assert.Contains(t, err.Error(), tt.errMsg)
				}
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

func TestMergeScriptSigningConfig(t *testing.T) {
	tests := []struct {
		name       string
		parent     ScriptSigningConfig
		child      ScriptSigningConfig
		wantErr    bool
		errMsg     string
		wantPolicy ScriptSigningPolicy
		wantMode   ScriptTrustMode
	}{
		{
			name:       "empty parent and child returns empty",
			parent:     ScriptSigningConfig{},
			child:      ScriptSigningConfig{},
			wantPolicy: ScriptSigningPolicyNone,
		},
		{
			name: "child inherits parent policy when child is empty",
			parent: ScriptSigningConfig{
				Policy:    ScriptSigningPolicyOptional,
				TrustMode: TrustModeAnyValid,
			},
			child:      ScriptSigningConfig{},
			wantPolicy: ScriptSigningPolicyOptional,
			wantMode:   TrustModeAnyValid,
		},
		{
			name: "child can tighten policy from optional to required",
			parent: ScriptSigningConfig{
				Policy:    ScriptSigningPolicyOptional,
				TrustMode: TrustModeAnyValid,
			},
			child: ScriptSigningConfig{
				Policy:    ScriptSigningPolicyRequired,
				TrustMode: TrustModeTrustedKeys,
				TrustedKeys: []TrustedKeyRef{
					{Name: "child-key", Thumbprint: "def456"},
				},
			},
			wantPolicy: ScriptSigningPolicyRequired,
			wantMode:   TrustModeTrustedKeys,
		},
		{
			name: "child can tighten policy from none to required",
			parent: ScriptSigningConfig{
				Policy: ScriptSigningPolicyNone,
			},
			child: ScriptSigningConfig{
				Policy:    ScriptSigningPolicyRequired,
				TrustMode: TrustModeAnyValid,
			},
			wantPolicy: ScriptSigningPolicyRequired,
			wantMode:   TrustModeAnyValid,
		},
		{
			name: "child cannot loosen policy from required to optional",
			parent: ScriptSigningConfig{
				Policy:    ScriptSigningPolicyRequired,
				TrustMode: TrustModeAnyValid,
			},
			child: ScriptSigningConfig{
				Policy: ScriptSigningPolicyOptional,
			},
			wantErr: true,
			errMsg:  "loosen",
		},
		{
			name: "child cannot loosen policy from required to none",
			parent: ScriptSigningConfig{
				Policy:    ScriptSigningPolicyRequired,
				TrustMode: TrustModeAnyValid,
			},
			child: ScriptSigningConfig{
				Policy: ScriptSigningPolicyNone,
			},
			wantErr: true,
			errMsg:  "loosen",
		},
		{
			name: "child cannot loosen policy from optional to none",
			parent: ScriptSigningConfig{
				Policy: ScriptSigningPolicyOptional,
			},
			child: ScriptSigningConfig{
				Policy: ScriptSigningPolicyNone,
			},
			wantErr: true,
			errMsg:  "loosen",
		},
		{
			name: "child overrides trusted keys",
			parent: ScriptSigningConfig{
				Policy:    ScriptSigningPolicyRequired,
				TrustMode: TrustModeTrustedKeys,
				TrustedKeys: []TrustedKeyRef{
					{Name: "parent-key", Thumbprint: "parent123"},
				},
			},
			child: ScriptSigningConfig{
				TrustedKeys: []TrustedKeyRef{
					{Name: "child-key", Thumbprint: "child456"},
				},
			},
			wantPolicy: ScriptSigningPolicyRequired,
			wantMode:   TrustModeTrustedKeys,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := MergeScriptSigningConfig(tt.parent, tt.child)
			if tt.wantErr {
				require.Error(t, err)
				if tt.errMsg != "" {
					assert.Contains(t, err.Error(), tt.errMsg)
				}
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantPolicy, result.Policy)
			if tt.wantMode != "" {
				assert.Equal(t, tt.wantMode, result.TrustMode)
			}
		})
	}
}

func TestScriptSigningConfigInConfigFile(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	configData := `steward:
  id: test-steward
  script_signing:
    policy: required
    trust_mode: trusted_keys
    trusted_keys:
      - name: corp-cert
        thumbprint: abc123def456

resources:
  - name: test-resource
    module: test-module
    config:
      key: value
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	cfg, err := LoadConfiguration(configFile)
	require.NoError(t, err)
	assert.Equal(t, ScriptSigningPolicyRequired, cfg.Steward.ScriptSigning.Policy)
	assert.Equal(t, TrustModeTrustedKeys, cfg.Steward.ScriptSigning.TrustMode)
	assert.Len(t, cfg.Steward.ScriptSigning.TrustedKeys, 1)
	assert.Equal(t, "corp-cert", cfg.Steward.ScriptSigning.TrustedKeys[0].Name)
	assert.Equal(t, "abc123def456", cfg.Steward.ScriptSigning.TrustedKeys[0].Thumbprint)
}

// TestLoadConfiguration_ScriptRepoURLIsRejected verifies that a config file containing
// the removed script_repo_url field is rejected with a clear error (clean break).
func TestLoadConfiguration_ScriptRepoURLIsRejected(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	configData := `steward:
  id: test-steward
  script_signing:
    policy: none
    script_repo_url: https://git.example.com/msp/scripts.git

resources:
  - name: test-resource
    module: test-module
    config:
      key: value
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	_, err := LoadConfiguration(configFile)
	require.Error(t, err, "config with removed script_repo_url field must fail to load")
}

// TestLoadConfiguration_StewardModeIsRejected verifies that a config file setting
// the removed steward.mode key is rejected with a clear error (Issue #4209). The
// key was accepted, defaulted, and round-tripped through the proto converter but
// never branched on anywhere in features/steward or cmd/steward — standalone vs.
// controller-connected operation is already selected by the CLI (--config vs.
// --regtoken), so the field never gated any behavior. Removing it makes an
// unknown "mode" key fail to load like any other unknown key (clean break).
func TestLoadConfiguration_StewardModeIsRejected(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	configData := `steward:
  id: test-steward
  mode: standalone

resources:
  - name: test-resource
    module: test-module
    config:
      key: value
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	_, err := LoadConfiguration(configFile)
	require.Error(t, err, "config setting the removed steward.mode key must fail to load")
	assert.Contains(t, err.Error(), "mode")
}

// TestLoadConfiguration_LoggingFormatIsRejected verifies that a config file setting
// the removed steward.logging.format key is rejected with a clear error (Issue
// #4209). The key was defaulted and merged by the tenant inheritance resolver but
// no logging setup ever read it — pkg/logging's central provider system routes
// all steward output through its own file provider (always JSON) once
// initialized, so a competing text/json switch on this struct field never had an
// observable effect. Removing it makes an unknown "format" key fail to load like
// any other unknown key (clean break).
func TestLoadConfiguration_LoggingFormatIsRejected(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	configData := `steward:
  id: test-steward
  logging:
    level: info
    format: json

resources:
  - name: test-resource
    module: test-module
    config:
      key: value
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	_, err := LoadConfiguration(configFile)
	require.Error(t, err, "config setting the removed steward.logging.format key must fail to load")
	assert.Contains(t, err.Error(), "format")
}

// TestLoadConfiguration_EmptyFileAppliesDefaults verifies that a completely empty
// configuration file loads without error and falls through to default application.
// The streaming YAML decoder returns io.EOF on an empty document; loadFromPath must
// treat that as an empty config rather than a parse failure.
func TestLoadConfiguration_EmptyFileAppliesDefaults(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "empty.cfg")
	require.NoError(t, os.WriteFile(configFile, []byte(""), 0644))

	cfg, err := LoadConfiguration(configFile)
	require.NoError(t, err, "empty config file must load without error")

	assert.NotEmpty(t, cfg.Steward.ID, "empty config defaults ID to hostname")
}

func TestValidateScriptSigningConfig_RequireSignedAdhoc_PolicyNone_Rejected(t *testing.T) {
	cfg := ScriptSigningConfig{
		Policy:             ScriptSigningPolicyNone,
		RequireSignedAdhoc: true,
	}
	err := validateScriptSigningConfig(cfg)
	require.Error(t, err, "require_signed_adhoc with policy:none must fail validation")
	assert.Contains(t, err.Error(), "require_signed_adhoc")
}

func TestValidateScriptSigningConfig_RequireSignedAdhoc_EmptyPolicy_Rejected(t *testing.T) {
	cfg := ScriptSigningConfig{
		// Policy is empty (equivalent to none)
		RequireSignedAdhoc: true,
	}
	err := validateScriptSigningConfig(cfg)
	require.Error(t, err, "require_signed_adhoc with empty policy must fail validation")
	assert.Contains(t, err.Error(), "require_signed_adhoc")
}

func TestValidateScriptSigningConfig_RequireSignedAdhoc_PolicyOptional_Valid(t *testing.T) {
	cfg := ScriptSigningConfig{
		Policy:             ScriptSigningPolicyOptional,
		RequireSignedAdhoc: true,
	}
	err := validateScriptSigningConfig(cfg)
	assert.NoError(t, err, "require_signed_adhoc with policy:optional must be valid")
}

func TestValidateScriptSigningConfig_RequireSignedAdhoc_PolicyRequired_Valid(t *testing.T) {
	cfg := ScriptSigningConfig{
		Policy:             ScriptSigningPolicyRequired,
		TrustMode:          TrustModeAnyValid,
		RequireSignedAdhoc: true,
	}
	err := validateScriptSigningConfig(cfg)
	assert.NoError(t, err, "require_signed_adhoc with policy:required must be valid")
}

func TestMergeScriptSigningConfig_RequireSignedAdhoc_InheritedFromParent(t *testing.T) {
	parent := ScriptSigningConfig{
		Policy:             ScriptSigningPolicyOptional,
		TrustMode:          TrustModeAnyValid,
		RequireSignedAdhoc: true,
	}
	child := ScriptSigningConfig{
		// Child does not set RequireSignedAdhoc
	}
	result, err := MergeScriptSigningConfig(parent, child)
	require.NoError(t, err)
	assert.True(t, result.RequireSignedAdhoc, "child must inherit RequireSignedAdhoc from parent")
}

func TestMergeScriptSigningConfig_RequireSignedAdhoc_ChildKeepsOwnTrue(t *testing.T) {
	parent := ScriptSigningConfig{
		Policy:             ScriptSigningPolicyOptional,
		RequireSignedAdhoc: false,
	}
	child := ScriptSigningConfig{
		Policy:             ScriptSigningPolicyOptional,
		RequireSignedAdhoc: true,
	}
	result, err := MergeScriptSigningConfig(parent, child)
	require.NoError(t, err)
	assert.True(t, result.RequireSignedAdhoc, "child's explicit RequireSignedAdhoc=true must be preserved")
}

func TestMergeScriptSigningConfig_RequireSignedAdhoc_ParentFalseChildFalse(t *testing.T) {
	parent := ScriptSigningConfig{
		Policy: ScriptSigningPolicyOptional,
	}
	child := ScriptSigningConfig{}
	result, err := MergeScriptSigningConfig(parent, child)
	require.NoError(t, err)
	assert.False(t, result.RequireSignedAdhoc, "RequireSignedAdhoc must be false when neither parent nor child sets it")
}

func TestBuildModuleSigningConfig(t *testing.T) {
	tests := []struct {
		name string
		cfg  ScriptSigningConfig
		want script.ModuleSigningConfig
	}{
		{
			name: "empty config maps to zero-value module config",
			cfg:  ScriptSigningConfig{},
			want: script.ModuleSigningConfig{TrustedKeys: []script.TrustedKeyEntry{}},
		},
		{
			name: "trust mode and allow_public_ca pass through",
			cfg: ScriptSigningConfig{
				TrustMode:     TrustModeTrustedKeysAndPublic,
				AllowPublicCA: true,
			},
			want: script.ModuleSigningConfig{
				TrustMode:     script.TrustMode("trusted_keys_and_public"),
				TrustedKeys:   []script.TrustedKeyEntry{},
				AllowPublicCA: true,
			},
		},
		{
			name: "trusted key fields are mapped per entry",
			cfg: ScriptSigningConfig{
				TrustMode: TrustModeTrustedKeys,
				TrustedKeys: []TrustedKeyRef{
					{Name: "ci-key", Thumbprint: "abc123"},
					{Name: "ref-key", PublicKeyRef: "secret://ref"},
				},
			},
			want: script.ModuleSigningConfig{
				TrustMode: script.TrustMode("trusted_keys"),
				TrustedKeys: []script.TrustedKeyEntry{
					{Name: "ci-key", Thumbprint: "abc123"},
					{Name: "ref-key", PublicKeyRef: "secret://ref"},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := BuildModuleSigningConfig(tt.cfg)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestBuildModuleSigningConfig_PolicyPassthrough covers the gap fixed by
// Issue #4399: script_signing.policy must reach the module's runtime signing
// config so the steward-wide floor can be enforced, not silently dropped.
func TestBuildModuleSigningConfig_PolicyPassthrough(t *testing.T) {
	tests := []struct {
		name       string
		policy     ScriptSigningPolicy
		wantPolicy script.SigningPolicy
	}{
		{name: "required policy passes through", policy: ScriptSigningPolicyRequired, wantPolicy: script.SigningPolicyRequired},
		{name: "optional policy passes through", policy: ScriptSigningPolicyOptional, wantPolicy: script.SigningPolicyOptional},
		{name: "none policy passes through", policy: ScriptSigningPolicyNone, wantPolicy: script.SigningPolicyNone},
		{name: "absent policy maps to empty (no floor, matches pre-#4399 behavior)", policy: "", wantPolicy: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := BuildModuleSigningConfig(ScriptSigningConfig{Policy: tt.policy})
			assert.Equal(t, tt.wantPolicy, got.Policy)
		})
	}
}

// TestScriptSigningCascade_EndToEnd_ParentRequiredChildAttemptsNone ties the
// tighten-only cascade (Story #4324, features/config/stewardtypes/validation.go
// — out of scope for #4399) to the enforcement wired up by this story: a child
// tenant cannot loosen an inherited "required" floor, and whatever config
// actually reaches the steward still enforces "required" end to end.
func TestScriptSigningCascade_EndToEnd_ParentRequiredChildAttemptsNone(t *testing.T) {
	parent := ScriptSigningConfig{Policy: ScriptSigningPolicyRequired, TrustMode: TrustModeAnyValid}
	child := ScriptSigningConfig{Policy: ScriptSigningPolicyNone}

	// The cascade rejects the child's attempt to loosen outright — the config
	// is never accepted, so the steward keeps enforcing the parent's floor
	// rather than silently dropping to "none".
	_, err := MergeScriptSigningConfig(parent, child)
	require.Error(t, err)

	// End to end: the floor that actually reaches the steward is still
	// "required" — confirm it is carried into the module's runtime config and
	// enforced, exactly as if the child's rejected loosening attempt had never
	// been proposed.
	signingCfg := BuildModuleSigningConfig(parent)
	require.Equal(t, script.SigningPolicyRequired, signingCfg.Policy)

	mod := script.NewModule()
	mod.SetSigningConfig(signingCfg)

	shell, content := testShellAndScript()
	unsigned := &script.ScriptConfig{
		Content: content,
		Shell:   shell,
		Timeout: 10 * time.Second,
		// SigningPolicy omitted: per-script default is "none" — must not bypass the floor.
	}

	err = mod.Set(context.Background(), "cascade-end-to-end", unsigned)
	require.Error(t, err, "unsigned script must be refused: the parent's 'required' floor holds end to end")
}

// testShellAndScript returns a minimal shell/content pair valid on the current platform.
func testShellAndScript() (script.ShellType, string) {
	if runtime.GOOS == "windows" {
		return script.ShellCmd, "echo Hello World"
	}
	return script.ShellBash, "echo 'Hello World'"
}

func TestScriptSigningConfigValidationInLoadConfiguration(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	// trusted_keys mode with empty key list should fail validation
	configData := `steward:
  id: test-steward
  script_signing:
    policy: required
    trust_mode: trusted_keys
    trusted_keys: []

resources:
  - name: test-resource
    module: test-module
    config:
      key: value
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	_, err := LoadConfiguration(configFile)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "trusted_keys")
}

// TestDriftModeFromControllerCfgBytes asserts that DriftMode is correctly parsed
// from controller-delivered cfg bytes (YAML), and that absence of drift_mode
// results in an empty field (treated as DriftModeApply by the executor).
func TestDriftModeFromControllerCfgBytes(t *testing.T) {
	// Simulate controller-delivered YAML bytes containing drift_mode: monitor.
	yamlMonitor := []byte(`
steward:
  id: test-steward
  drift_mode: monitor
resources: []
`)
	var cfgMonitor StewardConfig
	require.NoError(t, yaml.Unmarshal(yamlMonitor, &cfgMonitor))
	assert.Equal(t, DriftModeMonitor, cfgMonitor.Steward.DriftMode,
		"drift_mode: monitor must parse to DriftModeMonitor")

	// Simulate controller-delivered YAML bytes with drift_mode: apply.
	yamlApply := []byte(`
steward:
  id: test-steward
  drift_mode: apply
resources: []
`)
	var cfgApply StewardConfig
	require.NoError(t, yaml.Unmarshal(yamlApply, &cfgApply))
	assert.Equal(t, DriftModeApply, cfgApply.Steward.DriftMode,
		"drift_mode: apply must parse to DriftModeApply")

	// Absence of drift_mode field defaults to empty (executor treats empty as apply).
	yamlNoMode := []byte(`
steward:
  id: test-steward
resources: []
`)
	var cfgNoMode StewardConfig
	require.NoError(t, yaml.Unmarshal(yamlNoMode, &cfgNoMode))
	assert.Empty(t, cfgNoMode.Steward.DriftMode,
		"missing drift_mode must be empty (executor default: apply)")
}

// --- required_modules and module_trust parsing ---

// [REQUIRED TEST] cfg file with required_modules parses all fields correctly.
func TestLoadConfiguration_RequiredModules_ParsesCorrectly(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	configData := `steward:
  id: test-steward

required_modules:
  - name: cfgms/firewall
    version: "^1.0.0"
  - name: cfgms/package
    version: ">=2.0.0"

resources:
  - name: test-resource
    module: test-module
    config:
      key: value
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	cfg, err := LoadConfiguration(configFile)
	require.NoError(t, err)

	require.Len(t, cfg.RequiredModules, 2)
	assert.Equal(t, "cfgms/firewall", cfg.RequiredModules[0].Name)
	assert.Equal(t, "^1.0.0", cfg.RequiredModules[0].Version)
	assert.Equal(t, "cfgms/package", cfg.RequiredModules[1].Name)
	assert.Equal(t, ">=2.0.0", cfg.RequiredModules[1].Version)
}

// [REQUIRED TEST] module_trust: {mode: strict, additional_publishers: [vendor-a]} parses correctly.
func TestLoadConfiguration_ModuleTrust_StrictMode_ParsesCorrectly(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	configData := `steward:
  id: test-steward
  module_trust:
    mode: strict
    additional_publishers:
      - vendor-a

resources:
  - name: test-resource
    module: test-module
    config:
      key: value
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	cfg, err := LoadConfiguration(configFile)
	require.NoError(t, err)

	assert.Equal(t, ModuleTrustModeStrict, cfg.Steward.ModuleTrust.Mode)
	assert.Equal(t, []string{"vendor-a"}, cfg.Steward.ModuleTrust.AdditionalPublishers)
}

// [REQUIRED TEST] module_trust: {mode: invalid_value} returns a validation error.
func TestLoadConfiguration_ModuleTrust_InvalidMode_ReturnsError(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	configData := `steward:
  id: test-steward
  module_trust:
    mode: invalid_value

resources:
  - name: test-resource
    module: test-module
    config:
      key: value
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	_, err := LoadConfiguration(configFile)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "module_trust")
}

func TestLoadConfiguration_ModuleTrust_ControllerMode_Valid(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	configData := `steward:
  id: test-steward
  module_trust:
    mode: controller

resources:
  - name: test-resource
    module: test-module
    config:
      key: value
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	cfg, err := LoadConfiguration(configFile)
	require.NoError(t, err)
	assert.Equal(t, ModuleTrustModeController, cfg.Steward.ModuleTrust.Mode)
}

func TestLoadConfiguration_RequiredModules_TopLevel_NotUnderSteward(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	// required_modules must be top-level, NOT nested under steward:
	configData := `steward:
  id: test-steward

required_modules:
  - name: cfgms/firewall
    version: "^1.0.0"

resources: []
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	cfg, err := LoadConfiguration(configFile)
	require.NoError(t, err)
	require.Len(t, cfg.RequiredModules, 1)
	assert.Equal(t, "cfgms/firewall", cfg.RequiredModules[0].Name)
}

// TestDriftMode_LocalFileCannotSetIt asserts the security invariant:
// LoadConfiguration clears DriftMode so a tampered local file cannot flip
// a controller-connected steward into monitor mode.
func TestDriftMode_LocalFileCannotSetIt(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	configData := `steward:
  id: test-steward
  drift_mode: monitor

resources:
  - name: test-resource
    module: test-module
    config:
      key: value
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	cfg, err := LoadConfiguration(configFile)
	require.NoError(t, err, "config with drift_mode must load without error")
	assert.Empty(t, cfg.Steward.DriftMode,
		"DriftMode must be cleared after loading from local file (security invariant)")
}

// TestStewardConfig_LocalLauncherDeclarationCleared asserts the launcher
// declaration and its downgrade authorization, like drift_mode, come from
// controller-delivered config only: a local file cannot declare a launcher
// version or authorize a launcher downgrade.
func TestStewardConfig_LocalLauncherDeclarationCleared(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	configData := `steward:
  id: test-steward
  upgrade:
    desired_version: v0.9.1
    desired_launcher_version: v1.2.0
    allow_launcher_downgrade: true

resources:
  - name: test-resource
    module: test-module
    config:
      key: value
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	cfg, err := LoadConfiguration(configFile)
	require.NoError(t, err)
	assert.Empty(t, cfg.Steward.Upgrade.DesiredLauncherVersion,
		"desired_launcher_version must be cleared after loading from a local file")
	assert.False(t, cfg.Steward.Upgrade.AllowLauncherDowngrade,
		"allow_launcher_downgrade must be cleared after loading from a local file")
	assert.Equal(t, "v0.9.1", cfg.Steward.Upgrade.DesiredVersion, "other upgrade settings are kept")
}

// TestStewardConfig_LocalModuleDriftModesCleared asserts module_drift_modes, like
// drift_mode, is never honoured from a local file, even when its value is one
// validation would reject.
func TestStewardConfig_LocalModuleDriftModesCleared(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	configData := `steward:
  id: test-steward
  module_drift_modes:
    file: monitor
    bad.key: nonsense

resources:
  - name: test-resource
    module: test-module
    config:
      key: value
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	cfg, err := LoadConfiguration(configFile)
	require.NoError(t, err, "config with module_drift_modes must load without error")
	assert.Empty(t, cfg.Steward.ModuleDriftModes,
		"ModuleDriftModes must be cleared after loading from local file (security invariant)")
}

// --- observe_sweep_n (Issue #3104, ADR-024 Amendment 1 §3) ---

func TestLoadConfiguration_ObserveSweepN_ParsesExplicitValue(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	configData := `steward:
  id: test-steward
  observe_sweep_n: 3

resources:
  - name: test-resource
    module: file
    config:
      path: /tmp/x
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	cfg, err := LoadConfiguration(configFile)
	require.NoError(t, err)
	require.NotNil(t, cfg.Steward.ObserveSweepN)
	assert.Equal(t, 3, GetObserveSweepN(cfg))
}

func TestLoadConfiguration_ObserveSweepN_ZeroDisablesSweep(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	configData := `steward:
  id: test-steward
  observe_sweep_n: 0

resources:
  - name: test-resource
    module: file
    config:
      path: /tmp/x
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	cfg, err := LoadConfiguration(configFile)
	require.NoError(t, err)
	assert.Equal(t, 0, GetObserveSweepN(cfg),
		"observe_sweep_n: 0 must disable the Tier-2 sweep, not fall back to the default")
}

func TestLoadConfiguration_ObserveSweepN_AbsentUsesDefault(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	configData := `steward:
  id: test-steward

resources:
  - name: test-resource
    module: file
    config:
      path: /tmp/x
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	cfg, err := LoadConfiguration(configFile)
	require.NoError(t, err)
	assert.Nil(t, cfg.Steward.ObserveSweepN)
	assert.Equal(t, DefaultObserveSweepN, GetObserveSweepN(cfg))
}

func TestLoadConfiguration_ObserveSweepN_NegativeRejected(t *testing.T) {
	tempDir := t.TempDir()
	configFile := filepath.Join(tempDir, "test.cfg")

	configData := `steward:
  id: test-steward
  observe_sweep_n: -1

resources:
  - name: test-resource
    module: file
    config:
      path: /tmp/x
`
	require.NoError(t, os.WriteFile(configFile, []byte(configData), 0644))

	_, err := LoadConfiguration(configFile)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "observe_sweep_n")
}

func TestLoadConfiguration_RecordsLoadedBootConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "recorded-"+filepath.Base(dir)+".cfg")
	require.NoError(t, os.WriteFile(path, []byte("steward:\n  id: test\n"), 0o600))

	_, err := LoadConfiguration(path)
	require.NoError(t, err)
	assert.True(t, security.IsProtectedBootConfigPath(path))
}

func TestFindCandidate(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "steward.cfg")
	require.NoError(t, os.WriteFile(file, nil, 0o600))

	t.Run("present", func(t *testing.T) {
		found, err := findCandidate(file)
		require.NoError(t, err)
		assert.True(t, found)
	})
	for name, path := range map[string]string{
		"absent file":                filepath.Join(dir, "other.cfg"),
		"absent directory":           filepath.Join(dir, "none", "steward.cfg"),
		"parent is a regular file":   filepath.Join(file, "steward.cfg"),
		"ancestor is a regular file": filepath.Join(file, ".config", "steward.cfg"),
	} {
		t.Run(name, func(t *testing.T) {
			found, err := findCandidate(path)
			require.NoError(t, err)
			assert.False(t, found)
		})
	}

	unreachable := func(t *testing.T, path string) {
		t.Helper()
		found, err := findCandidate(path)
		assert.False(t, found)
		require.Error(t, err)
		assert.NotErrorIs(t, err, ErrNoConfiguration)
	}
	t.Run("file is a link to a missing target", func(t *testing.T) {
		link := filepath.Join(dir, "linked.cfg")
		testutil.MakeDanglingLink(t, link)
		unreachable(t, link)
	})
	t.Run("directory is a link to a missing target", func(t *testing.T) {
		link := filepath.Join(dir, "cfgms")
		testutil.MakeDanglingLink(t, link)
		unreachable(t, filepath.Join(link, "steward.cfg"))
	})
	t.Run("ancestor is a link to a missing target", func(t *testing.T) {
		link := filepath.Join(dir, "etc")
		testutil.MakeDanglingLink(t, link)
		unreachable(t, filepath.Join(link, "cfgms", "steward.cfg"))
	})
	t.Run("directory is a link to an empty directory", func(t *testing.T) {
		link := filepath.Join(dir, "mounted")
		testutil.MakeDirLink(t, t.TempDir(), link)
		found, err := findCandidate(filepath.Join(link, "steward.cfg"))
		require.NoError(t, err)
		assert.False(t, found)
	})
}

// TestLoadConfiguration_ReachableFileWinsOverUnreachableOne keeps the search
// order working when an earlier candidate cannot be reached, and says so in the
// log.
func TestLoadConfiguration_ReachableFileWinsOverUnreachableOne(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	testutil.MakeDanglingLink(t, filepath.Join(dir, security.BootConfigFileNames()[0]))
	_, err := LoadConfiguration("")
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNoConfiguration)

	require.NoError(t, os.WriteFile(security.BootConfigFileName, []byte("steward:\n  id: from-second\n"), 0o600))
	readLogs := logcapture.Start(t, "steward-config")
	cfg, err := LoadConfiguration("")
	require.NoError(t, err)
	assert.Equal(t, "from-second", cfg.Steward.ID)

	logged := logcapture.With(readLogs(), "WARN", "a higher-priority steward configuration file cannot be reached; settings in it have no effect")
	require.Len(t, logged, 1)
	assert.Contains(t, logged[0].Fields["loaded_path"], security.BootConfigFileName)
	assert.Contains(t, logged[0].Fields["error"], security.BootConfigFileNames()[0], "the Warn names the file that was passed over")
}

func TestLoadConfiguration_UnknownKeysStayRefusedBesideRetiredKeys(t *testing.T) {
	for name, content := range map[string]string{
		"another unknown key":       "steward:\n  id: s1\n  refresh_often: true\n",
		"beside the retired key":    "steward:\n  id: s1\n  dna_refresh_interval: 30m\n  refresh_often: true\n",
		"inside a merge":            "steward:\n  <<: {dna_refresh_interval: 30m, refresh_often: true}\n",
		"retired name at top level": "steward:\n  id: s1\ndna_refresh_interval: 30m\n",
		"retired name deeper":       "steward:\n  logging:\n    dna_refresh_interval: 30m\n",
		"deeper beside the real":    "steward:\n  dna_refresh_interval: 30m\n  logging:\n    dna_refresh_interval: 30m\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "steward.cfg")
			require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
			_, err := LoadConfiguration(path)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "not found in type")
		})
	}
}
