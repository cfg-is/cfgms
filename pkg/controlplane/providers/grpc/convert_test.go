// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package grpc

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestCommandRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Microsecond) // proto truncates to microseconds

	tests := []struct {
		name string
		cmd  *types.Command
	}{
		{
			name: "full command",
			cmd: &types.Command{
				ID:        "cmd-123",
				Type:      types.CommandSyncConfig,
				StewardID: "steward-1",
				TenantID:  "tenant-1",
				Timestamp: now,
				Params: map[string]interface{}{
					"version": "1.2.3",
					"nested":  map[string]interface{}{"key": "val"},
				},
			},
		},
		{
			name: "minimal command",
			cmd: &types.Command{
				ID:        "cmd-456",
				Type:      types.CommandSyncDNA,
				Timestamp: now,
			},
		},
		{
			name: "nil params",
			cmd: &types.Command{
				ID:        "cmd-789",
				Type:      types.CommandSyncConfig,
				StewardID: "steward-2",
				Timestamp: now,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pb := commandToProto(tt.cmd)
			require.NotNil(t, pb)

			result := commandFromProto(pb)
			require.NotNil(t, result)

			assert.Equal(t, tt.cmd.ID, result.ID)
			assert.Equal(t, tt.cmd.Type, result.Type)
			assert.Equal(t, tt.cmd.StewardID, result.StewardID)
			assert.Equal(t, tt.cmd.TenantID, result.TenantID)
			assert.Equal(t, tt.cmd.Timestamp.UTC(), result.Timestamp.UTC())

			if tt.cmd.Params != nil {
				require.NotNil(t, result.Params)
				// String values round-trip exactly
				if v, ok := tt.cmd.Params["version"]; ok {
					assert.Equal(t, v, result.Params["version"])
				}
			} else {
				assert.Nil(t, result.Params)
			}
		})
	}
}

func TestCommandNil(t *testing.T) {
	assert.Nil(t, commandToProto(nil))
	assert.Nil(t, commandFromProto(nil))
}

// allCommandTypes enumerates every types.Command* constant that must survive
// the proto round-trip. Add new constants here as they are defined in
// pkg/controlplane/types/messages.go. The guard test below asserts this list
// stays in sync with commandTypeToProto (Issue #1994).
var allCommandTypes = []types.CommandType{
	types.CommandSyncConfig,
	types.CommandSyncDNA,
	types.CommandReconnect,
	types.CommandExecuteScript,
	types.CommandRelayResponse,
	types.CommandPushSigningCert,
	types.CommandPushStewardBinary,
	types.CommandOpenTerminal,   // Issue #2760
	types.CommandObserveModules, // Issue #3104
	types.CommandStewardAction,  // Issue #4623

	types.CommandAdvertiseTransportAddress, // Issue #6254
}

func TestCommandTypeRoundTrip(t *testing.T) {
	// Every command type the controller can dispatch must survive the
	// semantic→proto→semantic round-trip. A type missing from either map
	// serialises to the zero enum value, which mutates the signed Type field
	// and makes steward-side signature verification fail (Issue #1943/#1948).
	for _, ct := range allCommandTypes {
		t.Run(string(ct), func(t *testing.T) {
			pb, ok := commandTypeToProto[ct]
			require.True(t, ok, "command type %q missing from commandTypeToProto", ct)
			require.NotEqual(t, transportpb.CommandType_COMMAND_TYPE_UNSPECIFIED, pb,
				"command type %q maps to the zero enum value", ct)
			result := protoToCommandType[pb]
			assert.Equal(t, ct, result)
		})
	}
}

// TestCommandTypeConvertMapsComplete guards against the class of omission from
// Issue #1992 and #1994: a Command* constant is added to messages.go but never
// added to the convert maps, causing silent Type-collapse to UNSPECIFIED on the
// wire. The slice length pin fails the test at compile-time if allCommandTypes
// and commandTypeToProto diverge.
func TestCommandTypeConvertMapsComplete(t *testing.T) {
	require.Len(t, allCommandTypes, len(commandTypeToProto),
		"allCommandTypes is out of sync with commandTypeToProto — "+
			"add the new Command* constant to both the slice and the convert maps")

	for _, ct := range allCommandTypes {
		_, inToProto := commandTypeToProto[ct]
		assert.True(t, inToProto, "command type %q missing from commandTypeToProto", ct)

		pbVal := commandTypeToProto[ct]
		_, inFromProto := protoToCommandType[pbVal]
		assert.True(t, inFromProto, "proto value for command type %q missing from protoToCommandType", ct)
	}
}

// TestCommandTypeProtoDescriptorComplete verifies that the embedded proto file
// descriptor (rawDesc) carries every CommandType enum value, so String(),
// gRPC reflection, and protojson render the symbolic name rather than the bare
// integer. Before the proto regen for Issue #1992, the hand-added values
// (7/8/9/10) were present only as Go constants and name/value maps — the
// descriptor blob still lacked them, so CommandType(8).String() rendered "8".
func TestCommandTypeProtoDescriptorComplete(t *testing.T) {
	cases := map[transportpb.CommandType]string{
		transportpb.CommandType_COMMAND_TYPE_RECONNECT:           "COMMAND_TYPE_RECONNECT",
		transportpb.CommandType_COMMAND_TYPE_EXECUTE_SCRIPT:      "COMMAND_TYPE_EXECUTE_SCRIPT",
		transportpb.CommandType_COMMAND_TYPE_PUSH_SIGNING_CERT:   "COMMAND_TYPE_PUSH_SIGNING_CERT",
		transportpb.CommandType_COMMAND_TYPE_PUSH_STEWARD_BINARY: "COMMAND_TYPE_PUSH_STEWARD_BINARY",
		transportpb.CommandType_COMMAND_TYPE_RELAY_RESPONSE:      "COMMAND_TYPE_RELAY_RESPONSE",
		transportpb.CommandType_COMMAND_TYPE_OPEN_TERMINAL:       "COMMAND_TYPE_OPEN_TERMINAL", // Issue #2760
		transportpb.CommandType_COMMAND_TYPE_OBSERVE_MODULES:     "COMMAND_TYPE_OBSERVE_MODULES",
		transportpb.CommandType_COMMAND_TYPE_STEWARD_ACTION:      "COMMAND_TYPE_STEWARD_ACTION", // Issue #4623
	}
	for ct, name := range cases {
		t.Run(name, func(t *testing.T) {
			// String() resolves through the descriptor; a missing descriptor value
			// would yield the decimal number instead of the symbolic name.
			assert.Equal(t, name, ct.String())
			// The descriptor must expose the value by number.
			vd := ct.Descriptor().Values().ByNumber(ct.Number())
			require.NotNil(t, vd, "enum value %d missing from proto descriptor", ct)
			assert.Equal(t, name, string(vd.Name()))
		})
	}
}

// newTestSigner returns a real Signer + Verifier pair backed by a fresh
// in-process CA. No mocks — real cryptographic operations.
func newTestSigner(t *testing.T) (signature.Signer, signature.Verifier) {
	t.Helper()
	ca, err := cert.NewCA(&cert.CAConfig{
		Organization: "CFGMS Test",
		Country:      "US",
		ValidityDays: 1,
		KeySize:      2048,
	})
	require.NoError(t, err)
	require.NoError(t, ca.Initialize(nil))

	sc, err := ca.GenerateServerCertificate(&cert.ServerCertConfig{
		CommonName:   "controller.test",
		DNSNames:     []string{"controller.test"},
		ValidityDays: 1,
		KeySize:      2048,
	})
	require.NoError(t, err)

	signer, err := signature.NewSigner(&signature.SignerConfig{
		PrivateKeyPEM:  sc.PrivateKeyPEM,
		CertificatePEM: sc.CertificatePEM,
	})
	require.NoError(t, err)

	verifier, err := signature.NewVerifier(&signature.VerifierConfig{
		CertificatePEM: sc.CertificatePEM,
	})
	require.NoError(t, err)

	return signer, verifier
}

// TestExecuteScriptSignedRoundTrip is the end-to-end regression for Issue #1992.
//
// The controller signs CommandSigningBytes over the execute_script command, the
// signed command is serialised to the wire proto, then reconstructed on the steward
// side. Before the fix, CommandExecuteScript was absent from both command-type
// conversion maps, so the proto Type collapsed to COMMAND_TYPE_UNSPECIFIED and the
// reconstructed Command.Type became "" — making the signing bytes (which include
// Type) differ and the steward-side signature verification fail.
//
// This test proves byte-for-byte signing-payload equality across the wire and that
// the real verifier accepts the reconstructed command.
func TestExecuteScriptSignedRoundTrip(t *testing.T) {
	signer, verifier := newTestSigner(t)

	cmd := &types.Command{
		ID:        "cmd-exec-1",
		Type:      types.CommandExecuteScript,
		StewardID: "steward-7",
		TenantID:  "root/msp-a/client-1",
		Timestamp: time.Now().Truncate(time.Microsecond),
		Params: map[string]interface{}{
			"script_content": base64.StdEncoding.EncodeToString([]byte("Write-Output 'hello'")),
			"execution_id":   "exec-abc-123",
			"shell":          "powershell",
			"run_id":         "run-42",
		},
	}

	// Controller side: sign the canonical bytes using the proto-wire-stable param map.
	rawParams := types.InterfaceParamsToStringMap(cmd.Params)
	signingBytes, err := types.CommandSigningBytes(cmd, rawParams)
	require.NoError(t, err)
	sig, err := signer.Sign(signingBytes)
	require.NoError(t, err)

	sc := &types.SignedCommand{Command: *cmd, Signature: sig}

	// Serialise to the wire proto and reconstruct on the steward side.
	pb := signedCommandToProto(sc)
	require.NotNil(t, pb)
	require.Equal(t, transportpb.CommandType_COMMAND_TYPE_EXECUTE_SCRIPT, pb.GetType(),
		"execute_script must not collapse to UNSPECIFIED on the wire")

	reconstructed := signedCommandFromProto(pb)
	require.NotNil(t, reconstructed)
	require.NotNil(t, reconstructed.Signature)

	// The Type must survive the round-trip — this is the field whose collapse
	// broke the signature in Issue #1992.
	require.Equal(t, types.CommandExecuteScript, reconstructed.Command.Type)

	// The signing bytes computed from the reconstructed command must equal the
	// original signing bytes byte-for-byte.
	reconstructedBytes, err := types.CommandSigningBytes(&reconstructed.Command, reconstructed.RawParams)
	require.NoError(t, err)
	assert.Equal(t, signingBytes, reconstructedBytes,
		"signing payload must be identical across the wire")

	// And the real verifier must accept the reconstructed command's signature.
	require.NoError(t, verifier.Verify(reconstructedBytes, reconstructed.Signature),
		"steward-side verification must succeed after the round-trip")
}

func TestEventRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Microsecond)

	tests := []struct {
		name  string
		event *types.Event
	}{
		{
			name: "full event",
			event: &types.Event{
				ID:        "evt-123",
				Type:      types.EventConfigApplied,
				StewardID: "steward-1",
				TenantID:  "tenant-1",
				Timestamp: now,
				CommandID: "cmd-123",
				Details:   map[string]interface{}{"modules": float64(5)},
				Severity:  "warning",
			},
		},
		{
			name: "minimal event",
			event: &types.Event{
				ID:        "evt-456",
				Type:      types.EventError,
				StewardID: "steward-2",
				Timestamp: now,
				Severity:  "error",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pb := eventToProto(tt.event)
			require.NotNil(t, pb)

			result := eventFromProto(pb)
			require.NotNil(t, result)

			assert.Equal(t, tt.event.ID, result.ID)
			assert.Equal(t, tt.event.Type, result.Type)
			assert.Equal(t, tt.event.StewardID, result.StewardID)
			assert.Equal(t, tt.event.TenantID, result.TenantID)
			assert.Equal(t, tt.event.Timestamp.UTC(), result.Timestamp.UTC())
			assert.Equal(t, tt.event.CommandID, result.CommandID)
			assert.Equal(t, tt.event.Severity, result.Severity)
		})
	}
}

func TestEventNil(t *testing.T) {
	assert.Nil(t, eventToProto(nil))
	assert.Nil(t, eventFromProto(nil))
}

// wireCrossingEventTypes lists every types.Event* constant that is published over
// the control plane (steward->controller) and therefore must survive the proto
// codec with its Type preserved. Each entry was confirmed against a real emit site
// (steward) and/or a type-routed handler (controller):
//
//   - EventConfigApplied, EventDNASynced, EventTaskCompleted, EventTaskFailed,
//     EventError                                  — pre-existing config/task/error reporting
//   - EventCommandReceived/Completed/Failed       — command lifecycle (Issue #1948)
//   - EventScriptCompleted                        — execute_script.go:212; dispatcher.go:158 (Issue #1997)
//   - EventDNAChanged                             — client_transport.go:991; server.go:1810
//   - EventRelayRequest                           — script_relay/relay.go:188; api/relay_handler.go:79
//   - EventStewardUpgradeDownloaded/Swapped/Committed/RolledBack
//     — client_transport_upgrade.go / PublishUpgradeLifecycleEvent
//
// Deliberately EXCLUDED:
//   - EventStewardUpgradeDispatched — documented as a controller-side label, but it
//     has no emit site (never passed to PublishEvent/publishEventWithQueue) and is
//     never serialized over the transport, so it needs no proto enum. If a controller
//     ever publishes it over the wire, add it here and to the proto enum.
var wireCrossingEventTypes = []types.EventType{
	types.EventConfigApplied,
	types.EventDNASynced,
	types.EventTaskCompleted,
	types.EventTaskFailed,
	types.EventError,
	types.EventCommandReceived,
	types.EventCommandCompleted,
	types.EventCommandFailed,
	types.EventScriptCompleted,
	types.EventDNAChanged,
	types.EventRelayRequest,
	types.EventStewardUpgradeDownloaded,
	types.EventStewardUpgradeSwapped,
	types.EventStewardUpgradeCommitted,
	types.EventStewardUpgradeRolledBack,
	types.EventObserveSweepRequest, // Issue #3104
}

func TestEventTypeRoundTrip(t *testing.T) {
	// Every wire-crossing event type must survive the semantic→proto→semantic
	// round-trip. A type missing from either map serialises to the zero enum
	// value, decodes to "" on the far side, and type-routed handlers never fire —
	// e.g. the dispatcher's script_completed filter, leaving `cfg steward exec`
	// runs stuck 0/1 (Issue #1997; same class as #1948).
	//
	// Guard against drift: if a new event type is added to the convert maps but
	// not to wireCrossingEventTypes, this list would silently stop being
	// exhaustive. Pin the slice length to the map size so the omission fails here.
	require.Len(t, wireCrossingEventTypes, len(eventTypeToProto),
		"wireCrossingEventTypes is out of sync with eventTypeToProto — add the new type to the slice")
	for _, et := range wireCrossingEventTypes {
		t.Run(string(et), func(t *testing.T) {
			pb, ok := eventTypeToProto[et]
			require.True(t, ok, "event type %q missing from eventTypeToProto", et)
			require.NotEqual(t, transportpb.EventType_EVENT_TYPE_UNSPECIFIED, pb,
				"event type %q maps to the zero enum value", et)
			result := protoToEventType[pb]
			assert.Equal(t, et, result)
		})
	}
}

// TestEventFullRoundTrip exercises the actual codec path (eventToProto ->
// eventFromProto) for every wire-crossing event type and asserts the Type is
// preserved. This is the guard that would have caught Issue #1997: building an
// Event{Type: EventScriptCompleted} and running it through the real conversion
// functions, rather than injecting it directly into a handler.
func TestEventFullRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Microsecond)
	for _, et := range wireCrossingEventTypes {
		t.Run(string(et), func(t *testing.T) {
			ev := &types.Event{
				ID:        "evt-" + string(et),
				Type:      et,
				StewardID: "steward-1",
				TenantID:  "root/msp-a/client-1",
				Timestamp: now,
				CommandID: "cmd-1",
				Severity:  "info",
			}
			pb := eventToProto(ev)
			require.NotNil(t, pb)
			require.NotEqual(t, transportpb.EventType_EVENT_TYPE_UNSPECIFIED, pb.GetType(),
				"event type %q collapsed to UNSPECIFIED on the wire", et)

			result := eventFromProto(pb)
			require.NotNil(t, result)
			assert.Equal(t, et, result.Type,
				"event type %q did not survive eventToProto->eventFromProto", et)
		})
	}
}

// TestEventTypeProtoDescriptorComplete verifies the embedded proto file
// descriptor (rawDesc) carries the EventType enum values added for Issue #1997,
// so String(), gRPC reflection, and protojson render the symbolic name rather
// than the bare integer.
func TestEventTypeProtoDescriptorComplete(t *testing.T) {
	cases := map[transportpb.EventType]string{
		transportpb.EventType_EVENT_TYPE_SCRIPT_COMPLETED:    "EVENT_TYPE_SCRIPT_COMPLETED",
		transportpb.EventType_EVENT_TYPE_DNA_CHANGED:         "EVENT_TYPE_DNA_CHANGED",
		transportpb.EventType_EVENT_TYPE_RELAY_REQUEST:       "EVENT_TYPE_RELAY_REQUEST",
		transportpb.EventType_EVENT_TYPE_UPGRADE_DOWNLOADED:  "EVENT_TYPE_UPGRADE_DOWNLOADED",
		transportpb.EventType_EVENT_TYPE_UPGRADE_SWAPPED:     "EVENT_TYPE_UPGRADE_SWAPPED",
		transportpb.EventType_EVENT_TYPE_UPGRADE_COMMITTED:   "EVENT_TYPE_UPGRADE_COMMITTED",
		transportpb.EventType_EVENT_TYPE_UPGRADE_ROLLED_BACK: "EVENT_TYPE_UPGRADE_ROLLED_BACK",
	}
	for et, name := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, name, et.String())
			vd := et.Descriptor().Values().ByNumber(et.Number())
			require.NotNil(t, vd, "enum value %d missing from proto descriptor", et)
			assert.Equal(t, name, string(vd.Name()))
		})
	}
}

func TestSeverityRoundTrip(t *testing.T) {
	allSeverities := []string{"info", "warning", "error", "critical"}
	for _, s := range allSeverities {
		t.Run(s, func(t *testing.T) {
			pb := severityToProto[s]
			result := protoToSeverity[pb]
			assert.Equal(t, s, result)
		})
	}
}

func TestHeartbeatRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Microsecond)

	tests := []struct {
		name string
		hb   *types.Heartbeat
	}{
		{
			name: "full heartbeat",
			hb: &types.Heartbeat{
				StewardID: "steward-1",
				TenantID:  "tenant-1",
				Status:    types.StatusHealthy,
				Timestamp: now,
				Metrics: map[string]interface{}{
					"cpu":    "45.2",
					"memory": "1024",
				},
				Version: "2.1.0",
			},
		},
		{
			name: "degraded no metrics",
			hb: &types.Heartbeat{
				StewardID: "steward-2",
				Status:    types.StatusDegraded,
				Timestamp: now,
			},
		},
		{
			name: "with active_sessions and connection_state",
			hb: &types.Heartbeat{
				StewardID:       "steward-3",
				Status:          types.StatusHealthy,
				Timestamp:       now,
				Version:         "3.0.0",
				ActiveSessions:  1,
				ConnectionState: "connected",
			},
		},
		{
			name: "with launcher identity",
			hb: &types.Heartbeat{
				StewardID:       "steward-4",
				Status:          types.StatusHealthy,
				Timestamp:       now,
				Version:         "3.1.0",
				LauncherVersion: "v1.4.0",
				LauncherSHA256:  strings.Repeat("ab", 32),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pb := heartbeatToProto(tt.hb)
			require.NotNil(t, pb)

			result := heartbeatFromProto(pb)
			require.NotNil(t, result)

			assert.Equal(t, tt.hb.StewardID, result.StewardID)
			assert.Equal(t, tt.hb.TenantID, result.TenantID)
			assert.Equal(t, tt.hb.Status, result.Status)
			assert.Equal(t, tt.hb.Timestamp.UTC(), result.Timestamp.UTC())
			assert.Equal(t, tt.hb.Version, result.Version)
			assert.Equal(t, tt.hb.ActiveSessions, result.ActiveSessions)
			assert.Equal(t, tt.hb.ConnectionState, result.ConnectionState)
			assert.Equal(t, tt.hb.LauncherVersion, result.LauncherVersion)
			assert.Equal(t, tt.hb.LauncherSHA256, result.LauncherSHA256)

			if tt.hb.Metrics != nil {
				require.NotNil(t, result.Metrics)
			} else {
				assert.Nil(t, result.Metrics)
			}
		})
	}
}

// TestHeartbeatLauncherIdentityWire verifies the launcher identity travels in
// its own Heartbeat fields over the wire encoding (not the Metrics side
// channel), and that a heartbeat from an older steward, which sets neither
// field, decodes with both empty.
func TestHeartbeatLauncherIdentityWire(t *testing.T) {
	sum := strings.Repeat("0f", 32)
	pb := heartbeatToProto(&types.Heartbeat{
		StewardID: "s1", Status: types.StatusHealthy, Timestamp: time.Now(),
		Version: "2.0.0", LauncherVersion: "v1.4.0", LauncherSHA256: sum,
	})
	assert.Empty(t, pb.GetMetrics(), "launcher identity must not use the metrics side channel")

	raw, err := proto.Marshal(pb)
	require.NoError(t, err)
	var decoded transportpb.Heartbeat
	require.NoError(t, proto.Unmarshal(raw, &decoded))
	got := heartbeatFromProto(&decoded)
	assert.Equal(t, "v1.4.0", got.LauncherVersion)
	assert.Equal(t, sum, got.LauncherSHA256)
	assert.Equal(t, "2.0.0", got.Version)

	desc := decoded.ProtoReflect().Descriptor().Fields()
	assert.Equal(t, "launcher_version", string(desc.ByNumber(12).Name()))
	assert.Equal(t, "launcher_sha256", string(desc.ByNumber(13).Name()))

	old, err := proto.Marshal(&transportpb.Heartbeat{StewardId: "s1", Version: "1.0.0"})
	require.NoError(t, err)
	var oldDecoded transportpb.Heartbeat
	require.NoError(t, proto.Unmarshal(old, &oldDecoded))
	oldHB := heartbeatFromProto(&oldDecoded)
	assert.Empty(t, oldHB.LauncherVersion)
	assert.Empty(t, oldHB.LauncherSHA256)
}

func TestHeartbeatNil(t *testing.T) {
	assert.Nil(t, heartbeatToProto(nil))
	assert.Nil(t, heartbeatFromProto(nil))
}

// TestHeartbeatDNAAggregateRootRoundTrip verifies that DNAAggregateRoot survives
// the heartbeatToProto → heartbeatFromProto round-trip via the Metrics side-channel
// (ADR-017 §7 / Issue #2906). The test also checks that:
//   - Pre-existing Metrics keys survive alongside the aggregate root.
//   - The dna_aggregate_root key is NOT visible in the returned Metrics map
//     (it is stripped during decode and surfaced in the dedicated field only).
func TestHeartbeatDNAAggregateRootRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Microsecond)

	t.Run("aggregate root only", func(t *testing.T) {
		hb := &types.Heartbeat{
			StewardID:        "steward-root",
			TenantID:         "tenant-root",
			Status:           types.StatusHealthy,
			Timestamp:        now,
			DNAAggregateRoot: "sha256:abc123",
		}

		pb := heartbeatToProto(hb)
		require.NotNil(t, pb)
		// The root must be encoded in the proto Metrics map.
		require.NotNil(t, pb.GetMetrics(), "proto Metrics must be non-nil when DNAAggregateRoot is set")
		assert.Equal(t, "sha256:abc123", pb.GetMetrics()["dna_aggregate_root"])

		result := heartbeatFromProto(pb)
		require.NotNil(t, result)
		assert.Equal(t, "sha256:abc123", result.DNAAggregateRoot,
			"DNAAggregateRoot must survive the proto round-trip")
		assert.Nil(t, result.Metrics,
			"dna_aggregate_root side-channel key must be stripped from Metrics after decode")
	})

	t.Run("aggregate root alongside existing metrics", func(t *testing.T) {
		// Use non-numeric string values; stringMapToInterfaceMap JSON-parses values
		// so numeric strings become float64 after the round-trip.
		hb := &types.Heartbeat{
			StewardID: "steward-mixed",
			Status:    types.StatusHealthy,
			Timestamp: now,
			Metrics: map[string]interface{}{
				"region": "us-east",
				"tier":   "standard",
			},
			DNAAggregateRoot: "sha256:def456",
		}

		pb := heartbeatToProto(hb)
		require.NotNil(t, pb)
		pbMetrics := pb.GetMetrics()
		require.NotNil(t, pbMetrics)
		assert.Equal(t, "sha256:def456", pbMetrics["dna_aggregate_root"])
		assert.Equal(t, "us-east", pbMetrics["region"])
		assert.Equal(t, "standard", pbMetrics["tier"])

		result := heartbeatFromProto(pb)
		require.NotNil(t, result)
		assert.Equal(t, "sha256:def456", result.DNAAggregateRoot)
		require.NotNil(t, result.Metrics, "user Metrics must survive alongside aggregate root")
		assert.Equal(t, "us-east", result.Metrics["region"])
		assert.Equal(t, "standard", result.Metrics["tier"])
		_, hasKey := result.Metrics["dna_aggregate_root"]
		assert.False(t, hasKey, "dna_aggregate_root must not appear in decoded Metrics")
	})

	t.Run("no aggregate root leaves metrics unaffected", func(t *testing.T) {
		hb := &types.Heartbeat{
			StewardID: "steward-noop",
			Status:    types.StatusHealthy,
			Timestamp: now,
			Metrics: map[string]interface{}{
				"env": "production",
			},
		}

		pb := heartbeatToProto(hb)
		result := heartbeatFromProto(pb)
		require.NotNil(t, result)
		assert.Empty(t, result.DNAAggregateRoot, "DNAAggregateRoot must be empty when not set")
		require.NotNil(t, result.Metrics)
		assert.Equal(t, "production", result.Metrics["env"])
	})
}

func TestHeartbeatStatusRoundTrip(t *testing.T) {
	allStatuses := []types.HeartbeatStatus{
		types.StatusHealthy,
		types.StatusDegraded,
		types.StatusError,
		types.StatusDisconnected,
	}
	for _, s := range allStatuses {
		t.Run(string(s), func(t *testing.T) {
			pb := heartbeatStatusToProto[s]
			result := protoToHeartbeatStatus[pb]
			assert.Equal(t, s, result)
		})
	}
}

func TestResponseRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Microsecond)

	tests := []struct {
		name string
		resp *types.Response
	}{
		{
			name: "success response",
			resp: &types.Response{
				CommandID: "cmd-123",
				StewardID: "steward-1",
				Success:   true,
				Message:   "command accepted",
				Timestamp: now,
				Details:   map[string]interface{}{"eta": "5s"},
			},
		},
		{
			name: "failure response",
			resp: &types.Response{
				CommandID: "cmd-456",
				StewardID: "steward-2",
				Success:   false,
				Message:   "insufficient permissions",
				Timestamp: now,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pb := responseToProto(tt.resp)
			require.NotNil(t, pb)

			result := responseFromProto(pb)
			require.NotNil(t, result)

			assert.Equal(t, tt.resp.CommandID, result.CommandID)
			assert.Equal(t, tt.resp.StewardID, result.StewardID)
			assert.Equal(t, tt.resp.Success, result.Success)
			assert.Equal(t, tt.resp.Message, result.Message)
			assert.Equal(t, tt.resp.Timestamp.UTC(), result.Timestamp.UTC())

			if tt.resp.Details != nil {
				require.NotNil(t, result.Details)
			} else {
				assert.Nil(t, result.Details)
			}
		})
	}
}

func TestResponseNil(t *testing.T) {
	assert.Nil(t, responseToProto(nil))
	assert.Nil(t, responseFromProto(nil))
}

func TestInterfaceMapToStringMap(t *testing.T) {
	tests := []struct {
		name     string
		input    map[string]interface{}
		expected map[string]string
	}{
		{
			name:     "nil map",
			input:    nil,
			expected: map[string]string{},
		},
		{
			name:     "string values",
			input:    map[string]interface{}{"a": "hello", "b": "world"},
			expected: map[string]string{"a": "hello", "b": "world"},
		},
		{
			name:     "numeric values",
			input:    map[string]interface{}{"count": float64(42), "pi": 3.14},
			expected: map[string]string{"count": "42", "pi": "3.14"},
		},
		{
			name:     "boolean values",
			input:    map[string]interface{}{"enabled": true, "debug": false},
			expected: map[string]string{"enabled": "true", "debug": "false"},
		},
		{
			name:  "nested object",
			input: map[string]interface{}{"nested": map[string]interface{}{"key": "val"}},
			expected: map[string]string{
				"nested": `{"key":"val"}`,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := interfaceMapToStringMap(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestStringMapToInterfaceMap(t *testing.T) {
	tests := []struct {
		name     string
		input    map[string]string
		expected map[string]interface{}
	}{
		{
			name:     "nil map",
			input:    nil,
			expected: map[string]interface{}{},
		},
		{
			name:     "plain strings",
			input:    map[string]string{"a": "hello", "b": "world"},
			expected: map[string]interface{}{"a": "hello", "b": "world"},
		},
		{
			name:     "numeric JSON",
			input:    map[string]string{"count": "42", "pi": "3.14"},
			expected: map[string]interface{}{"count": float64(42), "pi": 3.14},
		},
		{
			name:     "boolean JSON",
			input:    map[string]string{"enabled": "true"},
			expected: map[string]interface{}{"enabled": true},
		},
		{
			name:  "nested JSON object",
			input: map[string]string{"nested": `{"key":"val"}`},
			expected: map[string]interface{}{
				"nested": map[string]interface{}{"key": "val"},
			},
		},
		{
			name:     "non-JSON string kept as-is",
			input:    map[string]string{"msg": "hello world"},
			expected: map[string]interface{}{"msg": "hello world"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := stringMapToInterfaceMap(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestMapRoundTrip(t *testing.T) {
	original := map[string]interface{}{
		"string_val": "hello",
		"int_val":    float64(42),
		"bool_val":   true,
		"nested":     map[string]interface{}{"inner": "value"},
	}

	stringMap := interfaceMapToStringMap(original)
	result := stringMapToInterfaceMap(stringMap)

	assert.Equal(t, original, result)
}

// TestSigningPayloadVersion_RoundTrip: the payload version on a command and the
// versions on a heartbeat survive the proto conversion (#5174).
func TestSigningPayloadVersion_RoundTrip(t *testing.T) {
	sc := &types.SignedCommand{Command: types.Command{
		ID: "c1", Type: types.CommandSyncConfig, StewardID: "s1", Term: 4,
		SigningPayloadVersion: types.SigningPayloadV2,
	}}
	back := signedCommandFromProto(signedCommandToProto(sc))
	require.NotNil(t, back)
	assert.Equal(t, types.SigningPayloadV2, back.Command.SigningPayloadVersion)
	assert.Equal(t, uint64(4), back.Command.Term)

	absent := signedCommandFromProto(signedCommandToProto(&types.SignedCommand{Command: types.Command{ID: "c2", StewardID: "s1"}}))
	assert.Zero(t, absent.Command.SigningPayloadVersion)
}

// TestHeartbeat_BulkRootRoundTrip verifies DNABulkRoot travels through the real
// heartbeat conversion as a second Metrics side-channel key, and that a heartbeat
// from an older steward (no bulk key) still decodes.
func TestHeartbeat_BulkRootRoundTrip(t *testing.T) {
	now := time.Now().Truncate(time.Microsecond)

	t.Run("both roots plus user metrics", func(t *testing.T) {
		hb := &types.Heartbeat{
			StewardID: "s1", Status: types.StatusHealthy, Timestamp: now,
			DNAAggregateRoot: "agg", DNABulkRoot: "bulk",
			Metrics: map[string]interface{}{"region": "us-east"},
		}
		pb := heartbeatToProto(hb)
		assert.Equal(t, "bulk", pb.GetMetrics()["dna_bulk_root"])
		assert.Equal(t, "agg", pb.GetMetrics()["dna_aggregate_root"])

		got := heartbeatFromProto(pb)
		assert.Equal(t, "bulk", got.DNABulkRoot)
		assert.Equal(t, "agg", got.DNAAggregateRoot)
		assert.Equal(t, map[string]interface{}{"region": "us-east"}, got.Metrics)
	})

	t.Run("bulk root only strips key", func(t *testing.T) {
		pb := heartbeatToProto(&types.Heartbeat{StewardID: "s1", Status: types.StatusHealthy, Timestamp: now, DNABulkRoot: "bulk"})
		got := heartbeatFromProto(pb)
		assert.Equal(t, "bulk", got.DNABulkRoot)
		assert.Empty(t, got.DNAAggregateRoot)
		assert.Nil(t, got.Metrics)
	})

	t.Run("old-format heartbeat without bulk key", func(t *testing.T) {
		pb := heartbeatToProto(&types.Heartbeat{StewardID: "s1", Status: types.StatusHealthy, Timestamp: now, DNAAggregateRoot: "agg"})
		_, has := pb.GetMetrics()["dna_bulk_root"]
		assert.False(t, has, "empty bulk root must not be encoded")
		got := heartbeatFromProto(pb)
		assert.Empty(t, got.DNABulkRoot)
		assert.Equal(t, "agg", got.DNAAggregateRoot)
	})
}

func TestHeartbeatReasonsRoundTrip(t *testing.T) {
	hb := &types.Heartbeat{
		StewardID: "s1",
		Status:    types.StatusDegraded,
		Timestamp: time.Now(),
		Reasons: []types.HealthReason{
			{Component: "controller", Code: "subsystem.pending", Message: "subsystem not ready"},
			{Component: "dna", Code: "subsystem.pending", Message: "subsystem not ready"},
			{Component: "x", Code: types.ReasonCodeTamperDataDir, Message: "m"},
		},
	}
	got := heartbeatFromProto(heartbeatToProto(hb))
	require.NotNil(t, got)
	assert.Equal(t, hb.Reasons, got.Reasons)
}

func TestHeartbeatReasonsTruncatedBothDirections(t *testing.T) {
	long := types.HealthReason{
		Component: strings.Repeat("c", 200),
		Code:      strings.Repeat("d", 200),
		Message:   strings.Repeat("m", 1000),
	}
	check := func(t *testing.T, rs []types.HealthReason) {
		require.Len(t, rs, types.MaxHealthReasons)
		for _, r := range rs {
			assert.Len(t, r.Component, types.MaxHealthReasonComponent)
			assert.Len(t, r.Code, types.MaxHealthReasonCode)
			assert.Len(t, r.Message, types.MaxHealthReasonMessageLen)
		}
	}

	over := make([]types.HealthReason, 40)
	for i := range over {
		over[i] = long
	}

	// Send direction: heartbeatToProto bounds what goes on the wire.
	pb := heartbeatToProto(&types.Heartbeat{Reasons: over})
	require.Len(t, pb.Reasons, types.MaxHealthReasons)
	check(t, heartbeatFromProto(pb).Reasons)

	// Receive direction: an untrusted proto built without the send-side caps.
	raw := &transportpb.Heartbeat{}
	for i := 0; i < 40; i++ {
		raw.Reasons = append(raw.Reasons, &transportpb.HealthReason{
			Component: long.Component, Code: long.Code, Message: long.Message,
		})
	}
	check(t, heartbeatFromProto(raw).Reasons)
}

// TestSignedCommandFromProto_MarksUnmappedWireType pins that a wire type with no
// mapping is recorded on the decoded envelope (version skew, Issue #6263) and a
// mapped one is not.
func TestSignedCommandFromProto_MarksUnmappedWireType(t *testing.T) {
	mapped := signedCommandFromProto(&transportpb.Command{
		Id: "mapped", Type: transportpb.CommandType_COMMAND_TYPE_SYNC_CONFIG,
	})
	require.NotNil(t, mapped)
	assert.Nil(t, mapped.UnmappedWireType)
	assert.Equal(t, types.CommandSyncConfig, mapped.Command.Type)

	for name, wire := range map[string]transportpb.CommandType{
		"never assigned": transportpb.CommandType(9999),
		"unspecified":    transportpb.CommandType_COMMAND_TYPE_UNSPECIFIED,
	} {
		t.Run(name, func(t *testing.T) {
			got := signedCommandFromProto(&transportpb.Command{Id: "unmapped", Type: wire})
			require.NotNil(t, got)
			require.NotNil(t, got.UnmappedWireType)
			assert.Equal(t, int32(wire), *got.UnmappedWireType)
			assert.Empty(t, got.Command.Type)
		})
	}
}

func TestSignedCommandToProto_PositionIsNotOnTheWire(t *testing.T) {
	sc := &types.SignedCommand{Command: types.Command{
		ID: "push", Type: types.CommandPushSigningCert, StewardID: "steward-1",
		Timestamp: time.Now(), Params: map[string]interface{}{"key": "val"},
	}}
	without := signedCommandToProto(sc)
	sc.Position = types.NewStreamPosition(make(chan struct{}), func() {})
	with := signedCommandToProto(sc)

	assert.True(t, proto.Equal(without, with), "a position must not change the wire form")
	decoded := signedCommandFromProto(with)
	require.NotNil(t, decoded)
	assert.Nil(t, decoded.Position)
}

func TestLocalCapabilitiesDerivedFromBuild(t *testing.T) {
	caps := LocalCapabilities("steward-1")

	assert.Equal(t, "steward-1", caps.StewardID)
	assert.Equal(t, types.SupportedSigningPayloadVersions(), caps.SigningPayloadVersions)
	assert.Contains(t, caps.SigningPayloadVersions, types.SigningPayloadV2)
	assert.Equal(t, []string{types.FeatureLockedLibraryRun, types.FeaturePersonRunVerified}, caps.Features,
		"this build runs a person-signed library run while locked and verifies one while unlocked")
	assert.Equal(t, caps.Features, types.NormalizeDeclaredFeatures(caps.Features),
		"the declared names survive the receiver's normalisation")

	require.Len(t, caps.CommandTypes, len(protoToCommandType))
	for i, n := range caps.CommandTypes {
		_, ok := protoToCommandType[transportpb.CommandType(n)]
		assert.True(t, ok, "declared command type %d must be one the build maps", n)
		if i > 0 {
			assert.Less(t, caps.CommandTypes[i-1], n, "command types are sorted and unique")
		}
	}
}

func TestCapabilitiesRoundTrip(t *testing.T) {
	in := &types.StewardCapabilities{
		StewardID:              "steward-1",
		CommandTypes:           []int32{1, 2, 13},
		SigningPayloadVersions: []uint32{1, 2},
		Features:               []string{types.FeatureLockedLibraryRun, "other_feature"},
	}

	pb := capabilitiesToProto(in)
	require.NotNil(t, pb)
	assert.Equal(t, in.CommandTypes, pb.GetCommandTypes())
	assert.Equal(t, in.SigningPayloadVersions, pb.GetSigningPayloadVersions())
	assert.Equal(t, "steward-1", pb.GetStewardId())
	assert.Equal(t, in.Features, pb.GetFeatures())

	// Through the encoded bytes, as on the wire.
	raw, err := proto.Marshal(pb)
	require.NoError(t, err)
	decoded := &transportpb.StewardCapabilities{}
	require.NoError(t, proto.Unmarshal(raw, decoded))

	out := capabilitiesFromProto(decoded)
	assert.Equal(t, in, out)

	// The copy is independent of the wire message.
	pb.CommandTypes[0] = 99
	pb.Features[0] = "changed"
	assert.Equal(t, int32(1), in.CommandTypes[0])
	assert.Equal(t, types.FeatureLockedLibraryRun, in.Features[0])
}

// A declaration from a steward built before features existed carries none; it
// decodes with no features and its other lists unchanged.
func TestCapabilitiesWithoutFeaturesDecodeAsNone(t *testing.T) {
	pb := &transportpb.StewardCapabilities{CommandTypes: []int32{1}, SigningPayloadVersions: []uint32{1}, StewardId: "s"}
	raw, err := proto.Marshal(pb)
	require.NoError(t, err)
	decoded := &transportpb.StewardCapabilities{}
	require.NoError(t, proto.Unmarshal(raw, decoded))
	out := capabilitiesFromProto(decoded)
	assert.Empty(t, out.Features)
	assert.Equal(t, []int32{1}, out.CommandTypes)
}

func TestCapabilitiesNil(t *testing.T) {
	assert.Nil(t, capabilitiesToProto(nil))
	assert.Nil(t, capabilitiesFromProto(nil))
}

func TestIsKnownCommandTypeNumber(t *testing.T) {
	assert.False(t, isKnownCommandTypeNumber(0), "unspecified is not a declarable command type")
	assert.False(t, isKnownCommandTypeNumber(-1))
	assert.False(t, isKnownCommandTypeNumber(9999))
	for n := range transportpb.CommandType_name {
		if n != 0 {
			assert.True(t, isKnownCommandTypeNumber(n), "enum number %d", n)
		}
	}
}

// The controller gates sends on a steward's declared wire numbers using the table
// in the types package; it must agree with the table that puts a command on the
// wire.
func TestCommandTypeNumbersMatchTheWireEnum(t *testing.T) {
	for cmdType, pb := range commandTypeToProto {
		n, ok := types.CommandTypeNumber(cmdType)
		require.True(t, ok, "types.CommandTypeNumber does not know %q", cmdType)
		assert.Equal(t, int32(pb), n, "wire number of %q", cmdType)
	}
	assert.Len(t, types.KnownCommandTypes(), len(commandTypeToProto), "the two tables list the same types")
}

func TestControlMessageWithoutCapabilitiesDecodesAsAbsent(t *testing.T) {
	// A message carrying no capabilities field (what every older steward
	// sends) decodes with the member absent, and the reserved Heartbeat field and
	// name are untouched.
	msg := &transportpb.ControlMessage{Payload: &transportpb.ControlMessage_Heartbeat{Heartbeat: &transportpb.Heartbeat{StewardId: "s"}}}
	assert.Nil(t, msg.GetCapabilities())
	assert.NotNil(t, msg.GetHeartbeat())
	assert.Equal(t, "", (&transportpb.ControlMessage{}).GetCapabilities().GetStewardId())

	desc := (&transportpb.Heartbeat{}).ProtoReflect().Descriptor()
	assert.True(t, desc.ReservedRanges().Has(10), "Heartbeat field 10 stays reserved")
	assert.True(t, desc.ReservedNames().Has("signing_payload_versions"), "Heartbeat reserved name stays reserved")
}

// TestHeartbeatLauncherChangeWire verifies the launcher change status travels in
// its own Heartbeat fields (14, 15) and that a heartbeat from an older steward
// decodes with both empty.
func TestHeartbeatLauncherChangeWire(t *testing.T) {
	pb := heartbeatToProto(&types.Heartbeat{
		StewardID: "s1", Status: types.StatusHealthy, Timestamp: time.Now(),
		LauncherChangeState: "rolled_back", LauncherChangeVersion: "v1.4.0",
	})
	assert.Empty(t, pb.GetMetrics(), "launcher change status must not use the metrics side channel")

	raw, err := proto.Marshal(pb)
	require.NoError(t, err)
	var decoded transportpb.Heartbeat
	require.NoError(t, proto.Unmarshal(raw, &decoded))
	got := heartbeatFromProto(&decoded)
	assert.Equal(t, "rolled_back", got.LauncherChangeState)
	assert.Equal(t, "v1.4.0", got.LauncherChangeVersion)

	desc := decoded.ProtoReflect().Descriptor().Fields()
	assert.Equal(t, "launcher_change_state", string(desc.ByNumber(14).Name()))
	assert.Equal(t, "launcher_change_version", string(desc.ByNumber(15).Name()))

	old, err := proto.Marshal(&transportpb.Heartbeat{StewardId: "s1", Version: "1.0.0"})
	require.NoError(t, err)
	var oldDecoded transportpb.Heartbeat
	require.NoError(t, proto.Unmarshal(old, &oldDecoded))
	oldHB := heartbeatFromProto(&oldDecoded)
	assert.Empty(t, oldHB.LauncherChangeState)
	assert.Empty(t, oldHB.LauncherChangeVersion)
}

// TestHeartbeatLauncherPlacementWire verifies the declared launcher version and
// the placement state and error travel in their own Heartbeat fields (16, 17,
// 18), that the error is bounded on decode, and that a heartbeat from an older
// steward decodes with all three empty.
func TestHeartbeatLauncherPlacementWire(t *testing.T) {
	pb := heartbeatToProto(&types.Heartbeat{
		StewardID: "s1", Status: types.StatusHealthy, Timestamp: time.Now(),
		LauncherDeclaredVersion: "v1.4.0", LauncherPlacementState: "failed",
		LauncherPlacementError: "no launcher guard can run",
	})
	assert.Empty(t, pb.GetMetrics(), "launcher placement must not use the metrics side channel")

	raw, err := proto.Marshal(pb)
	require.NoError(t, err)
	var decoded transportpb.Heartbeat
	require.NoError(t, proto.Unmarshal(raw, &decoded))
	got := heartbeatFromProto(&decoded)
	assert.Equal(t, "v1.4.0", got.LauncherDeclaredVersion)
	assert.Equal(t, "failed", got.LauncherPlacementState)
	assert.Equal(t, "no launcher guard can run", got.LauncherPlacementError)

	desc := decoded.ProtoReflect().Descriptor().Fields()
	assert.Equal(t, "launcher_declared_version", string(desc.ByNumber(16).Name()))
	assert.Equal(t, "launcher_placement_state", string(desc.ByNumber(17).Name()))
	assert.Equal(t, "launcher_placement_error", string(desc.ByNumber(18).Name()))

	// An over-long error from an untrusted steward is cut on decode, on a rune
	// boundary.
	long := &transportpb.Heartbeat{StewardId: "s1", LauncherPlacementState: "failed",
		LauncherPlacementError: strings.Repeat("a", types.MaxLauncherPlacementErrorLen-1) + "\u00e9xyz"}
	raw, err = proto.Marshal(long)
	require.NoError(t, err)
	var longDecoded transportpb.Heartbeat
	require.NoError(t, proto.Unmarshal(raw, &longDecoded))
	cut := heartbeatFromProto(&longDecoded).LauncherPlacementError
	assert.Equal(t, strings.Repeat("a", types.MaxLauncherPlacementErrorLen-1), cut)

	old, err := proto.Marshal(&transportpb.Heartbeat{StewardId: "s1", Version: "1.0.0"})
	require.NoError(t, err)
	var oldDecoded transportpb.Heartbeat
	require.NoError(t, proto.Unmarshal(old, &oldDecoded))
	oldHB := heartbeatFromProto(&oldDecoded)
	assert.Empty(t, oldHB.LauncherDeclaredVersion)
	assert.Empty(t, oldHB.LauncherPlacementState)
	assert.Empty(t, oldHB.LauncherPlacementError)
}

// TestHeartbeatLauncherPlacementWire_InvalidUTF8 verifies a heartbeat whose
// launcher placement strings hold bytes that are not valid UTF-8 (a reason
// built from raw command output in a non-UTF-8 code page) still marshals:
// protobuf rejects such a string field, which would lose the whole heartbeat
// on every interval.
func TestHeartbeatLauncherPlacementWire_InvalidUTF8(t *testing.T) {
	pb := heartbeatToProto(&types.Heartbeat{
		StewardID: "s1", Status: types.StatusHealthy, Timestamp: time.Now(),
		LauncherDeclaredVersion: "v1.4.0\x81", LauncherPlacementState: "failed\x81",
		LauncherPlacementError: "schtasks /Run: \x81\x82 access denied",
	})
	raw, err := proto.Marshal(pb)
	require.NoError(t, err, "a heartbeat with invalid UTF-8 in the placement strings must still marshal")

	var decoded transportpb.Heartbeat
	require.NoError(t, proto.Unmarshal(raw, &decoded))
	got := heartbeatFromProto(&decoded)
	assert.Equal(t, "v1.4.0", got.LauncherDeclaredVersion)
	assert.Equal(t, "failed", got.LauncherPlacementState)
	assert.Equal(t, "schtasks /Run:  access denied", got.LauncherPlacementError)
}

func TestLocalCapabilitiesAddsOptionalFeatures(t *testing.T) {
	assert.NotContains(t, LocalCapabilities("steward-1").Features, types.FeatureRemoteRemoval)
	got := LocalCapabilities("steward-1", types.FeatureRemoteRemoval).Features
	assert.Equal(t, []string{types.FeatureLockedLibraryRun, types.FeaturePersonRunVerified, types.FeatureRemoteRemoval}, got)
	assert.Equal(t, "remote_removal_v1", types.FeatureRemoteRemoval)
	assert.Contains(t, types.NormalizeDeclaredFeatures(got), types.FeatureRemoteRemoval, "the controller keeps the name")
}
