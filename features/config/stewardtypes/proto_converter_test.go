// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package stewardtypes

import (
	"testing"
	"time"

	controller "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	protobuf "google.golang.org/protobuf/proto"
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

// TestToProtoFromProto_DesiredVersion_WireRoundTrip verifies that the ring-resolved
// desired_version survives a full gRPC wire round-trip (Marshal→Unmarshal), not merely
// the in-process ToProto/FromProto struct copy. Regression guard for Issue #2271: the
// field previously carried only a JSON struct tag with no protobuf tag or descriptor
// entry, so it was silently dropped during wire marshaling — the in-process converter
// tests passed while the field never reached the steward over gRPC.
func TestToProtoFromProto_DesiredVersion_WireRoundTrip(t *testing.T) {
	original := &StewardConfig{
		Steward: StewardSettings{
			ID: "wire-steward",
			Upgrade: UpgradeConfig{
				DesiredVersion: "v0.5.21",
			},
		},
	}

	msg, err := ToProto(original)
	require.NoError(t, err)
	require.Equal(t, "v0.5.21", msg.Steward.GetDesiredVersion())

	// Marshal over the wire and back — the path gRPC actually uses. A missing
	// protobuf tag/descriptor entry silently drops the field here.
	wire, err := protobuf.Marshal(msg)
	require.NoError(t, err)

	decoded := &controller.StewardConfig{}
	require.NoError(t, protobuf.Unmarshal(wire, decoded))
	require.Equal(t, "v0.5.21", decoded.Steward.GetDesiredVersion(),
		"desired_version must survive gRPC wire marshaling")

	restored, err := FromProto(decoded)
	require.NoError(t, err)
	assert.Equal(t, "v0.5.21", restored.Steward.Upgrade.DesiredVersion)
}

// TestToProtoFromProto_LauncherVersion_WireRoundTrip verifies the declared
// launcher version and its own downgrade authorization survive a full gRPC wire
// round-trip in both directions (ADR-013 Amendment 1), and that the launcher's
// authorization is independent of the steward binary's.
func TestToProtoFromProto_LauncherVersion_WireRoundTrip(t *testing.T) {
	for _, allow := range []bool{true, false} {
		original := &StewardConfig{
			Steward: StewardSettings{
				ID: "launcher-steward",
				Upgrade: UpgradeConfig{
					DesiredVersion:         "v0.9.1",
					DesiredLauncherVersion: "1.2.5",
					AllowLauncherDowngrade: allow,
				},
			},
		}

		msg, err := ToProto(original)
		require.NoError(t, err)
		require.Equal(t, "1.2.5", msg.Steward.GetDesiredLauncherVersion())
		require.Equal(t, allow, msg.Steward.GetAllowLauncherDowngrade())

		wire, err := protobuf.Marshal(msg)
		require.NoError(t, err)
		decoded := &controller.StewardConfig{}
		require.NoError(t, protobuf.Unmarshal(wire, decoded))

		restored, err := FromProto(decoded)
		require.NoError(t, err)
		assert.Equal(t, "1.2.5", restored.Steward.Upgrade.DesiredLauncherVersion)
		assert.Equal(t, allow, restored.Steward.Upgrade.AllowLauncherDowngrade)
		assert.Equal(t, "v0.9.1", restored.Steward.Upgrade.DesiredVersion)
		assert.False(t, restored.Steward.Upgrade.AllowDowngrade,
			"the launcher's authorization must not leak into the binary's allow_downgrade")
	}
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

// TestScriptSigningFromProto_NilIsZero verifies a config without a
// script-signing block converts to the zero value.
func TestScriptSigningFromProto_NilIsZero(t *testing.T) {
	assert.Equal(t, ScriptSigningConfig{}, ScriptSigningFromProto(nil))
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

// TestToProtoFromProto_AllFields verifies Secrets, ConvergeInterval, and ScriptSigning
// all survive a single round-trip together.
func TestToProtoFromProto_AllFields(t *testing.T) {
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

	assert.Equal(t, "/run/secrets", restored.Steward.Secrets.SecretsDir)
	assert.Equal(t, "vault", restored.Steward.Secrets.Provider)

	origDur, err := time.ParseDuration(original.Steward.ConvergeInterval)
	require.NoError(t, err)
	resDur, err := time.ParseDuration(restored.Steward.ConvergeInterval)
	require.NoError(t, err)
	assert.Equal(t, origDur, resDur)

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

// TestToProtoFromProto_RequiredModules_WireRoundTrip: the steward installs the modules
// that required_modules names, so the list must survive the wire, in its order.
func TestToProtoFromProto_RequiredModules_WireRoundTrip(t *testing.T) {
	required := []RequiredModule{
		{Name: "vendor-a/widget", Version: "1.2.0"},
		{Name: "cfgms/another", Version: "0.2.0"},
	}
	msg, err := ToProto(&StewardConfig{Steward: StewardSettings{ID: "s"}, RequiredModules: required})
	require.NoError(t, err)
	wire, err := protobuf.Marshal(msg)
	require.NoError(t, err)
	var received controller.StewardConfig
	require.NoError(t, protobuf.Unmarshal(wire, &received))

	restored, err := FromProto(&received)
	require.NoError(t, err)
	assert.Equal(t, required, restored.RequiredModules)

	msg, err = ToProto(&StewardConfig{Steward: StewardSettings{ID: "s"}})
	require.NoError(t, err)
	restored, err = FromProto(msg)
	require.NoError(t, err)
	assert.Nil(t, restored.RequiredModules)
}
