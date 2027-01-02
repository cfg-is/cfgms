// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors
// Version skew of the launcher declaration (ADR-013 Amendment 1, point 5): a
// steward built before StewardSettings carried desired_launcher_version (12)
// and allow_launcher_downgrade (13) still accepts the config that declares a
// launcher, and ignores the declaration.
package client

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"

	controllerpb "github.com/cfgis/cfgms/api/proto/controller"
	"github.com/cfgis/cfgms/features/config/signature"
	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
)

// StewardSettings field numbers the skew tests name.
const (
	stewardSettingsDesiredVersion         protowire.Number = 9
	stewardSettingsDriftMode              protowire.Number = 10
	stewardSettingsModuleDriftModes       protowire.Number = 11
	stewardSettingsDesiredLauncherVersion protowire.Number = 12
	stewardSettingsAllowLauncherDowngrade protowire.Number = 13
)

// stewardConfigRequiredModules is the field number of StewardConfig.required_modules.
const stewardConfigRequiredModules protowire.Number = 4

// skewConfig is a config the controller signs that declares a launcher and
// sets the StewardSettings fields around it.
func skewConfig(stewardID string) *controllerpb.StewardConfig {
	return &controllerpb.StewardConfig{
		Steward: &controllerpb.StewardSettings{
			Id:                     stewardID,
			ModulePaths:            []string{"/opt/cfgms/modules"},
			ConvergeInterval:       durationpb.New(10 * time.Minute),
			DesiredVersion:         "v1.3.0",
			DriftMode:              "monitor",
			ModuleDriftModes:       map[string]string{"file": "apply", "service": "monitor"},
			DesiredLauncherVersion: placeVersion,
			AllowLauncherDowngrade: true,
		},
		Modules: map[string]string{"file": "v1", "service": "v1"},
	}
}

// heldByStewardWithout returns what a steward whose StewardSettings has no
// fields nums holds after proto.Unmarshal of the SignedConfig wire bytes:
// every other field decoded, and the wire records of nums, in the order they
// arrived, kept as unknown fields of StewardSettings (what protobuf-go does
// with a field number its schema does not have).
func heldByStewardWithout(t *testing.T, wire []byte, nums ...protowire.Number) *controllerpb.SignedConfig {
	t.Helper()
	var held controllerpb.SignedConfig
	require.NoError(t, proto.Unmarshal(wire, &held))

	unknown := wireRecords(t, settingsRecordBytes(t, wire), nums...)
	require.NotEmpty(t, unknown, "the controller's config must carry the fields the older steward does not know")

	settings := held.Config.Steward.ProtoReflect()
	for _, n := range nums {
		fd := settings.Descriptor().Fields().ByNumber(n)
		require.NotNil(t, fd, "field %d", n)
		settings.Clear(fd)
	}
	settings.SetUnknown(append(settings.GetUnknown(), unknown...))
	return &held
}

// lengthDelimitedField returns the payload of the last record of field num in
// the encoded message b.
func lengthDelimitedField(t *testing.T, b []byte, num protowire.Number) []byte {
	t.Helper()
	var out []byte
	for len(b) > 0 {
		n, typ, tagLen := protowire.ConsumeTag(b)
		require.GreaterOrEqual(t, tagLen, 0, protowire.ParseError(tagLen))
		valLen := protowire.ConsumeFieldValue(n, typ, b[tagLen:])
		require.GreaterOrEqual(t, valLen, 0, protowire.ParseError(valLen))
		if n == num && typ == protowire.BytesType {
			v, m := protowire.ConsumeBytes(b[tagLen:])
			require.GreaterOrEqual(t, m, 0, protowire.ParseError(m))
			out = v
		}
		b = b[tagLen+valLen:]
	}
	require.NotNil(t, out, "field %d not found", num)
	return out
}

// wireRecords returns the complete records (tag and value) of the fields nums
// in the encoded message b, in wire order.
func wireRecords(t *testing.T, b []byte, nums ...protowire.Number) []byte {
	t.Helper()
	want := map[protowire.Number]bool{}
	for _, n := range nums {
		want[n] = true
	}
	var out []byte
	for len(b) > 0 {
		n, _, l := protowire.ConsumeField(b)
		require.GreaterOrEqual(t, l, 0, protowire.ParseError(l))
		if want[n] {
			out = append(out, b[:l]...)
		}
		b = b[l:]
	}
	return out
}

// TestOlderSteward_AcceptsLauncherDeclarationAndPlacesNothing emulates a
// steward built before the launcher fields: it still verifies the config's
// signature after the deterministic re-marshal (the unknown fields are written
// last, where fields 12 and 13 already are), applies the rest of the config,
// and has no launcher declaration, so it places nothing. The same config on a
// current steward carries the declaration.
func TestOlderSteward_AcceptsLauncherDeclarationAndPlacesNothing(t *testing.T) {
	_, signer, certPEM := newSigningCA(t)
	// The steward trusts the controller's signing certificate, as registration leaves it.
	c, err := NewTransportClient(&TransportConfig{
		ControllerURL:  "localhost:4433",
		SigningCertPEM: certPEM,
		Logger:         newTestLogger(t),
	})
	require.NoError(t, err)
	wire := marshalSignedConfig(t, signer, skewConfig("steward-skew"))

	// A current steward decodes the declaration from the same bytes.
	current, err := c.decodeVerifiedConfig("skew", "v-skew", wire)
	require.NoError(t, err)
	assert.Equal(t, placeVersion, current.Steward.Upgrade.DesiredLauncherVersion)
	assert.True(t, current.Steward.Upgrade.AllowLauncherDowngrade)

	held := heldByStewardWithout(t, wire, stewardSettingsDesiredLauncherVersion, stewardSettingsAllowLauncherDowngrade)
	require.Empty(t, held.Config.Steward.GetDesiredLauncherVersion())
	require.False(t, held.Config.Steward.GetAllowLauncherDowngrade())

	verified, err := signature.VerifyProtoConfig(c.buildVerifierOnDemand(), held)
	require.NoError(t, err, "a steward that predates the launcher fields must still accept the signed config")

	goCfg, err := stewardconfig.FromProto(verified)
	require.NoError(t, err)
	assert.Empty(t, goCfg.Steward.Upgrade.DesiredLauncherVersion, "an older steward sees no launcher declaration")
	assert.False(t, goCfg.Steward.Upgrade.AllowLauncherDowngrade)
	// The fields it knows are applied as delivered.
	assert.Equal(t, "v1.3.0", goCfg.Steward.Upgrade.DesiredVersion)
	assert.Equal(t, stewardconfig.DriftMode("monitor"), goCfg.Steward.DriftMode)
	assert.Equal(t, "steward-skew", goCfg.Steward.ID)

	// A launcher-managed steward that holds this config places nothing, though
	// the controller serves a valid launcher.
	f := validLauncherFixture(t)
	f.c.triggerLauncherConvergence(context.Background(),
		goCfg.Steward.Upgrade.DesiredLauncherVersion, goCfg.Steward.Upgrade.AllowLauncherDowngrade)
	assert.Empty(t, f.rec.seen(), "nothing may be downloaded")
	f.assertNoLauncherChange(t)
}

// TestOlderSteward_UnknownFieldBelowAKnownOneFailsVerification shows the
// condition the previous test depends on. A steward that lacks a field numbered
// below one it knows writes that field after the known ones when it re-marshals,
// so the bytes differ from the signed ones and the config is refused. New
// StewardSettings fields therefore take numbers above every existing one
// (api/proto/controller/config.proto).
func TestOlderSteward_UnknownFieldBelowAKnownOneFailsVerification(t *testing.T) {
	_, signer, certPEM := newSigningCA(t)
	verifier, err := signature.NewVerifier(&signature.VerifierConfig{CertificatePEM: []byte(certPEM)})
	require.NoError(t, err)
	// One map entry, so the wire order of module_drift_modes is fixed whatever
	// the marshal (see TestOlderSteward_UnknownMapFieldDependsOnWireOrder).
	cfg := skewConfig("steward-skew")
	cfg.Steward.ModuleDriftModes = map[string]string{"service": "monitor"}
	wire := marshalSignedConfig(t, signer, cfg)

	held := heldByStewardWithout(t, wire, stewardSettingsDesiredVersion)
	require.NotEmpty(t, held.Config.Steward.GetDriftMode(), "a known field above the unknown one is set")

	_, err = signature.VerifyProtoConfig(verifier, held)
	require.Error(t, err)

	// Control: the same steward without the out-of-order gap verifies.
	held = heldByStewardWithout(t, wire, stewardSettingsDriftMode, stewardSettingsModuleDriftModes,
		stewardSettingsDesiredLauncherVersion, stewardSettingsAllowLauncherDowngrade)
	_, err = signature.VerifyProtoConfig(verifier, held)
	require.NoError(t, err)
}

// TestOlderSteward_UnknownMapFieldDependsOnWireOrder: the controller sends the
// SignedConfig as proto.Marshal output (features/controller/transport/config_handler.go),
// which writes map entries in random order, while the signature covers the
// deterministic marshal (entries sorted by key). A steward that does not know a
// map field keeps its entries verbatim, so it verifies only when they arrived
// sorted. The scalar launcher fields 12 and 13 have one record each, the same
// bytes whatever the marshal, so the launcher declaration is not affected.
func TestOlderSteward_UnknownMapFieldDependsOnWireOrder(t *testing.T) {
	_, signer, certPEM := newSigningCA(t)
	verifier, err := signature.NewVerifier(&signature.VerifierConfig{CertificatePEM: []byte(certPEM)})
	require.NoError(t, err)
	signed, err := signature.SignProtoConfig(signer, skewConfig("steward-skew"))
	require.NoError(t, err)
	sorted, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	require.NoError(t, err)
	olderFields := []protowire.Number{stewardSettingsDriftMode, stewardSettingsModuleDriftModes,
		stewardSettingsDesiredLauncherVersion, stewardSettingsAllowLauncherDowngrade}

	// Map entries in sorted order, as the signature covers them: verifies.
	held := heldByStewardWithout(t, sorted, olderFields...)
	_, err = signature.VerifyProtoConfig(verifier, held)
	require.NoError(t, err)

	// The same entries in the other order, which proto.Marshal may send: refused.
	settings := held.Config.Steward.ProtoReflect()
	settings.SetUnknown(reverseRecordsOf(t, settings.GetUnknown(), stewardSettingsModuleDriftModes))
	_, err = signature.VerifyProtoConfig(verifier, held)
	require.Error(t, err)

	// Fields 12 and 13 arrive as the same bytes from every marshal the controller
	// may produce.
	want := wireRecords(t, settingsRecordBytes(t, sorted), stewardSettingsDesiredLauncherVersion, stewardSettingsAllowLauncherDowngrade)
	for i := 0; i < 50; i++ {
		wire, err := proto.Marshal(signed)
		require.NoError(t, err)
		require.Equal(t, want, wireRecords(t, settingsRecordBytes(t, wire),
			stewardSettingsDesiredLauncherVersion, stewardSettingsAllowLauncherDowngrade))
	}
}

// settingsRecordBytes returns the encoded StewardSettings inside SignedConfig wire bytes.
func settingsRecordBytes(t *testing.T, wire []byte) []byte {
	t.Helper()
	return lengthDelimitedField(t, configRecordBytes(t, wire),
		(&controllerpb.StewardConfig{}).ProtoReflect().Descriptor().Fields().ByName("steward").Number())
}

// configRecordBytes returns the encoded StewardConfig inside SignedConfig wire bytes.
func configRecordBytes(t *testing.T, wire []byte) []byte {
	t.Helper()
	return lengthDelimitedField(t, wire,
		(&controllerpb.SignedConfig{}).ProtoReflect().Descriptor().Fields().ByName("config").Number())
}

// reverseRecordsOf returns b with the records of field num in reverse order and
// every other record in place.
func reverseRecordsOf(t *testing.T, b []byte, num protowire.Number) []byte {
	t.Helper()
	var records [][]byte
	var positions []int
	for len(b) > 0 {
		n, _, l := protowire.ConsumeField(b)
		require.GreaterOrEqual(t, l, 0, protowire.ParseError(l))
		if n == num {
			positions = append(positions, len(records))
		}
		records = append(records, b[:l])
		b = b[l:]
	}
	require.Greater(t, len(positions), 1, "field %d needs two records to reorder", num)
	for i, j := 0, len(positions)-1; i < j; i, j = i+1, j-1 {
		records[positions[i]], records[positions[j]] = records[positions[j]], records[positions[i]]
	}
	var out []byte
	for _, r := range records {
		out = append(out, r...)
	}
	return out
}

// TestOlderSteward_AcceptsRequiredModules: a steward built before StewardConfig carried
// required_modules still verifies a config that has them, and installs none.
func TestOlderSteward_AcceptsRequiredModules(t *testing.T) {
	_, signer, certPEM := newSigningCA(t)
	verifier, err := signature.NewVerifier(&signature.VerifierConfig{CertificatePEM: []byte(certPEM)})
	require.NoError(t, err)
	cfg := skewConfig("steward-skew")
	cfg.RequiredModules = []*controllerpb.RequiredModule{
		{Name: "vendor-a/widget", Version: "1.2.0"},
		{Name: "cfgms/another", Version: "0.2.0"},
	}
	wire := marshalSignedConfig(t, signer, cfg)

	var held controllerpb.SignedConfig
	require.NoError(t, proto.Unmarshal(wire, &held))
	unknown := wireRecords(t, configRecordBytes(t, wire), stewardConfigRequiredModules)
	require.NotEmpty(t, unknown)
	held.Config.RequiredModules = nil
	held.Config.ProtoReflect().SetUnknown(unknown)

	verified, err := signature.VerifyProtoConfig(verifier, &held)
	require.NoError(t, err, "a steward that predates required_modules must still accept the signed config")
	goCfg, err := stewardconfig.FromProto(verified)
	require.NoError(t, err)
	assert.Empty(t, goCfg.RequiredModules)
	assert.Equal(t, "v1.3.0", goCfg.Steward.Upgrade.DesiredVersion)
}
