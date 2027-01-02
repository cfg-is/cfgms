// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package config

import (
	"math"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/cfgis/cfgms/features/config/stewardtypes"
)

// TestToProtoFromProto_RoundTrip verifies that the basic StewardConfig fields
// survive a ToProto→FromProto round-trip without loss.
func TestToProtoFromProto_RoundTrip(t *testing.T) {
	original := &StewardConfig{
		Steward: StewardSettings{
			ID:          "test-steward",
			ModulePaths: []string{"/opt/modules", "/usr/local/modules"},
			Logging: LoggingConfig{
				Level: "info",
			},
			ErrorHandling: ErrorHandlingConfig{
				ModuleLoadFailure:  ActionContinue,
				ResourceFailure:    ActionWarn,
				ConfigurationError: ActionFail,
			},
		},
		Resources: []ResourceConfig{
			{
				Name:   "test-resource",
				Module: "file",
				Config: map[string]interface{}{"path": "/etc/test", "content": "hello"},
			},
		},
		Modules: map[string]string{
			"file": "/opt/modules/file",
		},
	}

	proto, err := ToProto(original)
	require.NoError(t, err)
	require.NotNil(t, proto)

	restored, err := FromProto(proto)
	require.NoError(t, err)
	require.NotNil(t, restored)

	assert.Equal(t, original.Steward.ID, restored.Steward.ID)
	assert.Equal(t, original.Steward.ModulePaths, restored.Steward.ModulePaths)
	assert.Equal(t, original.Steward.Logging.Level, restored.Steward.Logging.Level)
	assert.Equal(t, original.Steward.ErrorHandling.ModuleLoadFailure, restored.Steward.ErrorHandling.ModuleLoadFailure)
	assert.Equal(t, original.Steward.ErrorHandling.ResourceFailure, restored.Steward.ErrorHandling.ResourceFailure)
	assert.Equal(t, original.Steward.ErrorHandling.ConfigurationError, restored.Steward.ErrorHandling.ConfigurationError)
	assert.Equal(t, original.Modules, restored.Modules)
	require.Len(t, restored.Resources, 1)
	assert.Equal(t, "test-resource", restored.Resources[0].Name)
	assert.Equal(t, "file", restored.Resources[0].Module)
}

// TestToProtoFromProto_Secrets verifies the Secrets field survives a round-trip.
func TestToProtoFromProto_Secrets(t *testing.T) {
	original := &StewardConfig{
		Steward: StewardSettings{
			ID: "secrets-steward",
			Secrets: SecretsConfig{
				SecretsDir: "/var/lib/cfgms/secrets",
				Provider:   "steward",
			},
			Logging:       LoggingConfig{Level: "info"},
			ErrorHandling: ErrorHandlingConfig{ModuleLoadFailure: ActionContinue, ResourceFailure: ActionWarn, ConfigurationError: ActionFail},
		},
	}

	proto, err := ToProto(original)
	require.NoError(t, err)
	require.NotNil(t, proto.Steward.Secrets)
	assert.Equal(t, "/var/lib/cfgms/secrets", proto.Steward.Secrets["secrets_dir"])
	assert.Equal(t, "steward", proto.Steward.Secrets["provider"])

	restored, err := FromProto(proto)
	require.NoError(t, err)
	assert.Equal(t, "/var/lib/cfgms/secrets", restored.Steward.Secrets.SecretsDir)
	assert.Equal(t, "steward", restored.Steward.Secrets.Provider)
}

// TestToProtoFromProto_DesiredVersion verifies the controller-declared
// desired_version survives a ToProto→FromProto round-trip. Regression guard for
// the steward-side converter dropping Upgrade.DesiredVersion, which silently
// disabled version auto-convergence and self-fetch on every delivered config
// (Issues #2260 / #2833).
func TestToProtoFromProto_DesiredVersion(t *testing.T) {
	original := &StewardConfig{
		Steward: StewardSettings{
			ID:            "upgrade-steward",
			Upgrade:       UpgradeConfig{DesiredVersion: "v0.9.44"},
			Logging:       LoggingConfig{Level: "info"},
			ErrorHandling: ErrorHandlingConfig{ModuleLoadFailure: ActionContinue, ResourceFailure: ActionWarn, ConfigurationError: ActionFail},
		},
	}

	proto, err := ToProto(original)
	require.NoError(t, err)
	assert.Equal(t, "v0.9.44", proto.Steward.DesiredVersion,
		"ToProto must serialise desired_version into the proto steward block")

	restored, err := FromProto(proto)
	require.NoError(t, err)
	assert.Equal(t, "v0.9.44", restored.Steward.Upgrade.DesiredVersion,
		"FromProto must restore desired_version so delivered config drives version convergence")
}

// TestToProtoFromProto_LauncherVersion verifies the steward-side converter
// carries the declared launcher version and allow_launcher_downgrade both ways,
// so a delivered config drives launcher convergence (ADR-013 Amendment 1).
func TestToProtoFromProto_LauncherVersion(t *testing.T) {
	original := &StewardConfig{
		Steward: StewardSettings{
			ID:            "launcher-steward",
			Upgrade:       UpgradeConfig{DesiredLauncherVersion: "1.3.0", AllowLauncherDowngrade: true},
			Logging:       LoggingConfig{Level: "info"},
			ErrorHandling: ErrorHandlingConfig{ModuleLoadFailure: ActionContinue, ResourceFailure: ActionWarn, ConfigurationError: ActionFail},
		},
	}

	proto, err := ToProto(original)
	require.NoError(t, err)
	assert.Equal(t, "1.3.0", proto.Steward.DesiredLauncherVersion)
	assert.True(t, proto.Steward.AllowLauncherDowngrade)

	restored, err := FromProto(proto)
	require.NoError(t, err)
	assert.Equal(t, "1.3.0", restored.Steward.Upgrade.DesiredLauncherVersion)
	assert.True(t, restored.Steward.Upgrade.AllowLauncherDowngrade)
	assert.False(t, restored.Steward.Upgrade.AllowDowngrade,
		"allow_launcher_downgrade must not set the binary's allow_downgrade")
}

// TestToProtoFromProto_ConvergeInterval verifies ConvergeInterval survives a round-trip.
func TestToProtoFromProto_ConvergeInterval(t *testing.T) {
	original := &StewardConfig{
		Steward: StewardSettings{
			ID:               "interval-steward",
			ConvergeInterval: "45m",
			Logging:          LoggingConfig{Level: "info"},
			ErrorHandling:    ErrorHandlingConfig{ModuleLoadFailure: ActionContinue, ResourceFailure: ActionWarn, ConfigurationError: ActionFail},
		},
	}

	proto, err := ToProto(original)
	require.NoError(t, err)
	require.NotNil(t, proto.Steward.ConvergeInterval)
	assert.Equal(t, 45*time.Minute, proto.Steward.ConvergeInterval.AsDuration())

	restored, err := FromProto(proto)
	require.NoError(t, err)
	// The round-trip converts "45m" → Duration → String(). Go formats 45m as "45m0s".
	// Parse both and compare as durations.
	originalDur, err := time.ParseDuration(original.Steward.ConvergeInterval)
	require.NoError(t, err)
	restoredDur, err := time.ParseDuration(restored.Steward.ConvergeInterval)
	require.NoError(t, err)
	assert.Equal(t, originalDur, restoredDur)
}

// TestToProtoFromProto_ScriptSigning verifies ScriptSigning survives a round-trip.
func TestToProtoFromProto_ScriptSigning(t *testing.T) {
	original := &StewardConfig{
		Steward: StewardSettings{
			ID: "signing-steward",
			ScriptSigning: ScriptSigningConfig{
				Policy:    ScriptSigningPolicyRequired,
				TrustMode: TrustModeTrustedKeys,
				TrustedKeys: []TrustedKeyRef{
					{
						Name:         "ops-key",
						Thumbprint:   "AA:BB:CC:DD",
						PublicKeyRef: "refs/keys/ops",
					},
				},
			},
			Logging:       LoggingConfig{Level: "info"},
			ErrorHandling: ErrorHandlingConfig{ModuleLoadFailure: ActionContinue, ResourceFailure: ActionWarn, ConfigurationError: ActionFail},
		},
	}

	proto, err := ToProto(original)
	require.NoError(t, err)
	require.NotNil(t, proto.Steward.ScriptSigning)
	assert.Equal(t, "required", proto.Steward.ScriptSigning.Policy)
	assert.Equal(t, "trusted_keys", proto.Steward.ScriptSigning.TrustMode)
	require.Len(t, proto.Steward.ScriptSigning.TrustedKeys, 1)
	assert.Equal(t, "ops-key", proto.Steward.ScriptSigning.TrustedKeys[0].Name)
	assert.Equal(t, "AA:BB:CC:DD", proto.Steward.ScriptSigning.TrustedKeys[0].Thumbprint)
	assert.Equal(t, "refs/keys/ops", proto.Steward.ScriptSigning.TrustedKeys[0].PublicKeyRef)

	restored, err := FromProto(proto)
	require.NoError(t, err)
	ss := restored.Steward.ScriptSigning
	assert.Equal(t, ScriptSigningPolicyRequired, ss.Policy)
	assert.Equal(t, TrustModeTrustedKeys, ss.TrustMode)
	require.Len(t, ss.TrustedKeys, 1)
	assert.Equal(t, "ops-key", ss.TrustedKeys[0].Name)
	assert.Equal(t, "AA:BB:CC:DD", ss.TrustedKeys[0].Thumbprint)
	assert.Equal(t, "refs/keys/ops", ss.TrustedKeys[0].PublicKeyRef)
}

// TestToProtoFromProto_AllThreeNewFields verifies Secrets, ConvergeInterval, and
// ScriptSigning all survive a single round-trip together.
func TestToProtoFromProto_AllThreeNewFields(t *testing.T) {
	original := &StewardConfig{
		Steward: StewardSettings{
			ID: "full-steward",
			Secrets: SecretsConfig{
				SecretsDir: "/run/secrets",
				Provider:   "vault",
			},
			ConvergeInterval: "15m",
			ScriptSigning: ScriptSigningConfig{
				Policy:        ScriptSigningPolicyOptional,
				TrustMode:     TrustModeAnyValid,
				AllowPublicCA: true,
			},
			Logging:       LoggingConfig{Level: "debug"},
			ErrorHandling: ErrorHandlingConfig{ModuleLoadFailure: ActionContinue, ResourceFailure: ActionWarn, ConfigurationError: ActionFail},
		},
	}

	proto, err := ToProto(original)
	require.NoError(t, err)

	restored, err := FromProto(proto)
	require.NoError(t, err)

	// Secrets
	assert.Equal(t, "/run/secrets", restored.Steward.Secrets.SecretsDir)
	assert.Equal(t, "vault", restored.Steward.Secrets.Provider)

	// ConvergeInterval
	origDur, err := time.ParseDuration(original.Steward.ConvergeInterval)
	require.NoError(t, err)
	resDur, err := time.ParseDuration(restored.Steward.ConvergeInterval)
	require.NoError(t, err)
	assert.Equal(t, origDur, resDur)

	// ScriptSigning
	assert.Equal(t, ScriptSigningPolicyOptional, restored.Steward.ScriptSigning.Policy)
	assert.Equal(t, TrustModeAnyValid, restored.Steward.ScriptSigning.TrustMode)
	assert.True(t, restored.Steward.ScriptSigning.AllowPublicCA)
}

// TestToProto_NilConfig verifies that ToProto returns an error on nil input.
func TestToProto_NilConfig(t *testing.T) {
	proto, err := ToProto(nil)
	assert.Error(t, err)
	assert.Nil(t, proto)
	assert.Contains(t, err.Error(), "config is nil")
}

// TestFromProto_NilProto verifies that FromProto returns an error on nil input.
func TestFromProto_NilProto(t *testing.T) {
	cfg, err := FromProto(nil)
	assert.Error(t, err)
	assert.Nil(t, cfg)
	assert.Contains(t, err.Error(), "proto config is nil")
}

// TestToProto_InvalidConvergeInterval verifies that an unparseable converge_interval
// causes ToProto to return an error rather than silently dropping or corrupting the field.
func TestToProto_InvalidConvergeInterval(t *testing.T) {
	cfg := &StewardConfig{
		Steward: StewardSettings{
			ID:               "bad-interval-steward",
			ConvergeInterval: "not-a-duration",
			Logging:          LoggingConfig{Level: "info"},
			ErrorHandling:    ErrorHandlingConfig{ModuleLoadFailure: ActionContinue, ResourceFailure: ActionWarn, ConfigurationError: ActionFail},
		},
	}
	proto, err := ToProto(cfg)
	assert.Error(t, err)
	assert.Nil(t, proto)
	assert.Contains(t, err.Error(), "invalid converge_interval")
}

// TestToProtoFromProto_RequiredModules: a steward keeps the modules it must install.
func TestToProtoFromProto_RequiredModules(t *testing.T) {
	required := []stewardtypes.RequiredModule{{Name: "vendor-a/widget", Version: "1.2.0"}}
	proto, err := ToProto(&StewardConfig{Steward: StewardSettings{ID: "s"}, RequiredModules: required})
	require.NoError(t, err)
	restored, err := FromProto(proto)
	require.NoError(t, err)
	assert.Equal(t, required, restored.RequiredModules)
}

// TestFromProto_NumberTypes verifies that a delivered resource config has the
// types YAML gives: a whole number that an int can hold is an int at every depth,
// any other number a float64, and every other value is unchanged.
func TestFromProto_NumberTypes(t *testing.T) {
	declared := map[string]interface{}{
		"small":            1024,
		"zero":             0,
		"negative":         -5,
		"million":          1000000,
		"large":            1234567890123,
		"most_negative":    math.MinInt64,
		"above_int":        float64(1 << 63),
		"huge":             1e300,
		"decimal":          0.75,
		"large_decimal":    1000000.5,
		"negative_decimal": -2.5,
		"enabled":          true,
		"disabled":         false,
		"text":             "1000000",
		"nothing":          nil,
		"block": map[string]interface{}{
			"count": 2000000,
			"ratio": 1.5,
			"inner": map[string]interface{}{"port": 443, "on": true},
		},
		"list": []interface{}{
			1, 3000000, 2.5, "a", false,
			map[string]interface{}{"id": 7},
			[]interface{}{8, 8.5},
		},
		"empty_block": map[string]interface{}{},
		"empty_list":  []interface{}{},
	}
	pb, err := ToProto(&StewardConfig{Resources: []ResourceConfig{{Name: "r", Module: "m", Config: declared}}})
	require.NoError(t, err)

	restored, err := FromProto(pb)
	require.NoError(t, err)
	require.Len(t, restored.Resources, 1)
	assert.Equal(t, declared, restored.Resources[0].Config)

	data, err := yaml.Marshal(restored)
	require.NoError(t, err)
	var fromYAML StewardConfig
	require.NoError(t, yaml.Unmarshal(data, &fromYAML))
	require.Len(t, fromYAML.Resources, 1)
	assert.Equal(t, declared, fromYAML.Resources[0].Config, "YAML keeps every value and type")
}
