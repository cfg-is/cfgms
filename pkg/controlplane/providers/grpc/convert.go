// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package grpc

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/pkg/controlplane/types"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// sigParamKey is the reserved params key used to carry the signature through
// the existing proto Command.params wire field without requiring a proto change.
// Two leading underscores prevent collision with user-defined command params.
const sigParamKey = "__sig"

// --- Command conversion ---

// commandTypeToProto maps semantic CommandType to proto enum.
// The proto enum retains COMMAND_TYPE_CONNECT_DATAPLANE, COMMAND_TYPE_VALIDATE_CONFIG,
// COMMAND_TYPE_EXECUTE_TASK, and COMMAND_TYPE_SHUTDOWN for wire compatibility with older
// stewards. The corresponding Go constants were removed (Issue #831); unknown types received
// over the wire map to the zero value and are ignored by handlers.
var commandTypeToProto = map[types.CommandType]transportpb.CommandType{
	types.CommandSyncConfig:        transportpb.CommandType_COMMAND_TYPE_SYNC_CONFIG,
	types.CommandSyncDNA:           transportpb.CommandType_COMMAND_TYPE_SYNC_DNA,
	types.CommandReconnect:         transportpb.CommandType_COMMAND_TYPE_RECONNECT,
	types.CommandExecuteScript:     transportpb.CommandType_COMMAND_TYPE_EXECUTE_SCRIPT,
	types.CommandRelayResponse:     transportpb.CommandType_COMMAND_TYPE_RELAY_RESPONSE, // Issue #1994
	types.CommandPushSigningCert:   transportpb.CommandType_COMMAND_TYPE_PUSH_SIGNING_CERT,
	types.CommandPushStewardBinary: transportpb.CommandType_COMMAND_TYPE_PUSH_STEWARD_BINARY,
	types.CommandOpenTerminal:      transportpb.CommandType_COMMAND_TYPE_OPEN_TERMINAL,   // Issue #2760
	types.CommandObserveModules:    transportpb.CommandType_COMMAND_TYPE_OBSERVE_MODULES, // Issue #3104
	types.CommandStewardAction:     transportpb.CommandType_COMMAND_TYPE_STEWARD_ACTION,  // Issue #4623

	types.CommandAdvertiseTransportAddress: transportpb.CommandType_COMMAND_TYPE_ADVERTISE_TRANSPORT_ADDRESS, // Issue #6254
}

// protoToCommandType maps proto enum to semantic CommandType.
var protoToCommandType = map[transportpb.CommandType]types.CommandType{
	transportpb.CommandType_COMMAND_TYPE_SYNC_CONFIG:         types.CommandSyncConfig,
	transportpb.CommandType_COMMAND_TYPE_SYNC_DNA:            types.CommandSyncDNA,
	transportpb.CommandType_COMMAND_TYPE_RECONNECT:           types.CommandReconnect,
	transportpb.CommandType_COMMAND_TYPE_EXECUTE_SCRIPT:      types.CommandExecuteScript,
	transportpb.CommandType_COMMAND_TYPE_RELAY_RESPONSE:      types.CommandRelayResponse, // Issue #1994
	transportpb.CommandType_COMMAND_TYPE_PUSH_SIGNING_CERT:   types.CommandPushSigningCert,
	transportpb.CommandType_COMMAND_TYPE_PUSH_STEWARD_BINARY: types.CommandPushStewardBinary,
	transportpb.CommandType_COMMAND_TYPE_OPEN_TERMINAL:       types.CommandOpenTerminal,   // Issue #2760
	transportpb.CommandType_COMMAND_TYPE_OBSERVE_MODULES:     types.CommandObserveModules, // Issue #3104
	transportpb.CommandType_COMMAND_TYPE_STEWARD_ACTION:      types.CommandStewardAction,  // Issue #4623

	transportpb.CommandType_COMMAND_TYPE_ADVERTISE_TRANSPORT_ADDRESS: types.CommandAdvertiseTransportAddress, // Issue #6254
}

func commandToProto(cmd *types.Command) *transportpb.Command {
	if cmd == nil {
		return nil
	}
	pb := &transportpb.Command{
		Id:        cmd.ID,
		Type:      commandTypeToProto[cmd.Type],
		StewardId: cmd.StewardID,
		TenantId:  cmd.TenantID,
		Timestamp: timestamppb.New(cmd.Timestamp),
		Term:      cmd.Term,

		SigningPayloadVersion: cmd.SigningPayloadVersion,
		SignerChainPem:        cmd.SignerChainPEM,
	}
	if len(cmd.Params) > 0 {
		pb.Params = interfaceMapToStringMap(cmd.Params)
	}
	return pb
}

func commandFromProto(pb *transportpb.Command) *types.Command {
	if pb == nil {
		return nil
	}
	cmd := &types.Command{
		ID:        pb.GetId(),
		Type:      protoToCommandType[pb.GetType()],
		StewardID: pb.GetStewardId(),
		TenantID:  pb.GetTenantId(),
		Timestamp: protoTimestampToTime(pb.GetTimestamp()),
		Term:      pb.GetTerm(),

		SigningPayloadVersion: pb.GetSigningPayloadVersion(),
		SignerChainPEM:        pb.GetSignerChainPem(),
	}
	if len(pb.GetParams()) > 0 {
		cmd.Params = stringMapToInterfaceMap(pb.GetParams())
	}
	return cmd
}

// signedCommandToProto serialises a SignedCommand to the wire proto Command.
//
// The params come from sc.RawParams when it is set: a command this process
// received (a peer node's forward) goes out with the exact strings it arrived
// with, which are the strings its signature covers. Re-encoding the decoded
// Command.Params instead would reorder JSON object keys and normalise numbers,
// and the steward would refuse the command. A command built here has no
// RawParams and its params are encoded from Command.Params.
//
// The signature (when present) is JSON-encoded and embedded in the proto params
// map under sigParamKey so no proto schema change is required.
func signedCommandToProto(sc *types.SignedCommand) *transportpb.Command {
	if sc == nil {
		return nil
	}
	pb := commandToProto(&sc.Command)
	if pb == nil {
		return nil
	}
	if len(sc.RawParams) > 0 {
		// A copy: the signature entry below must not reach the caller's map.
		pb.Params = make(map[string]string, len(sc.RawParams)+1)
		for k, v := range sc.RawParams {
			pb.Params[k] = v
		}
	}
	// The envelope's chain travels when set (the provider has already stripped it
	// for a steward that is not locked down); otherwise the inner command's.
	if len(sc.SignerChainPEM) > 0 {
		pb.SignerChainPem = sc.SignerChainPEM
	}
	if sc.Signature != nil {
		sigJSON, err := json.Marshal(sc.Signature)
		if err == nil {
			if pb.Params == nil {
				pb.Params = make(map[string]string)
			}
			pb.Params[sigParamKey] = string(sigJSON)
		}
	}
	return pb
}

// signedCommandFromProto reconstructs a SignedCommand from the wire proto Command.
//
// It extracts the signature from the reserved sigParamKey entry (if present)
// and strips that key from the params so it does not appear in Command.Params.
func signedCommandFromProto(pb *transportpb.Command) *types.SignedCommand {
	if pb == nil {
		return nil
	}

	var sig *signature.ConfigSignature
	filteredParams := make(map[string]string, len(pb.GetParams()))
	for k, v := range pb.GetParams() {
		if k == sigParamKey {
			var s signature.ConfigSignature
			if err := json.Unmarshal([]byte(v), &s); err == nil {
				sig = &s
			}
			continue
		}
		filteredParams[k] = v
	}

	// Rebuild the proto Command without the sig key so commandFromProto sees
	// only the real user params.
	pbClean := &transportpb.Command{
		Id:        pb.GetId(),
		Type:      pb.GetType(),
		StewardId: pb.GetStewardId(),
		TenantId:  pb.GetTenantId(),
		Timestamp: pb.GetTimestamp(),
		Params:    filteredParams,
		Term:      pb.GetTerm(),

		SigningPayloadVersion: pb.GetSigningPayloadVersion(),
		SignerChainPem:        pb.GetSignerChainPem(),
	}
	cmd := commandFromProto(pbClean)
	if cmd == nil {
		return nil
	}
	sc := &types.SignedCommand{
		Command:        *cmd,
		Signature:      sig,
		SignerChainPEM: cmd.SignerChainPEM,
	}
	// A wire type with no mapping decodes to an empty Command.Type, so the signed
	// bytes cannot be rebuilt. Record it so the receiver refuses the command as
	// unsupported rather than reporting a signature mismatch (version skew).
	if _, ok := protoToCommandType[pb.GetType()]; !ok {
		wire := int32(pb.GetType())
		sc.UnmappedWireType = &wire
	}
	// Preserve the proto-wire string map for signature verification. The handler
	// must verify against this form, not cmd.Params, because stringMapToInterfaceMap
	// JSON-decodes numeric-looking strings (e.g. "1.0" → float64) making the bytes
	// differ from what the controller signed.
	if len(filteredParams) > 0 {
		sc.RawParams = filteredParams
	}
	return sc
}

// --- Event conversion ---

// eventTypeToProto maps semantic EventType to proto enum.
var eventTypeToProto = map[types.EventType]transportpb.EventType{
	types.EventConfigApplied:    transportpb.EventType_EVENT_TYPE_CONFIG_APPLIED,
	types.EventDNASynced:        transportpb.EventType_EVENT_TYPE_DNA_SYNCED,
	types.EventTaskCompleted:    transportpb.EventType_EVENT_TYPE_TASK_COMPLETED,
	types.EventTaskFailed:       transportpb.EventType_EVENT_TYPE_TASK_FAILED,
	types.EventError:            transportpb.EventType_EVENT_TYPE_ERROR,
	types.EventCommandReceived:  transportpb.EventType_EVENT_TYPE_COMMAND_RECEIVED,
	types.EventCommandCompleted: transportpb.EventType_EVENT_TYPE_COMMAND_COMPLETED,
	types.EventCommandFailed:    transportpb.EventType_EVENT_TYPE_COMMAND_FAILED,
	// Issue #1997: events published steward->controller over the wire. Without these
	// entries the type collapses to EVENT_TYPE_UNSPECIFIED and decodes to "" on the
	// controller, so type-routed handlers never fire (e.g. dispatcher script_completed,
	// server DNA-change handler, relay handler, upgrade lifecycle).
	types.EventScriptCompleted:          transportpb.EventType_EVENT_TYPE_SCRIPT_COMPLETED,
	types.EventDNAChanged:               transportpb.EventType_EVENT_TYPE_DNA_CHANGED,
	types.EventRelayRequest:             transportpb.EventType_EVENT_TYPE_RELAY_REQUEST,
	types.EventStewardUpgradeDownloaded: transportpb.EventType_EVENT_TYPE_UPGRADE_DOWNLOADED,
	types.EventStewardUpgradeSwapped:    transportpb.EventType_EVENT_TYPE_UPGRADE_SWAPPED,
	types.EventStewardUpgradeCommitted:  transportpb.EventType_EVENT_TYPE_UPGRADE_COMMITTED,
	types.EventStewardUpgradeRolledBack: transportpb.EventType_EVENT_TYPE_UPGRADE_ROLLED_BACK,
	types.EventObserveSweepRequest:      transportpb.EventType_EVENT_TYPE_OBSERVE_SWEEP_REQUEST, // Issue #3104
}

// protoToEventType maps proto enum to semantic EventType.
var protoToEventType = map[transportpb.EventType]types.EventType{
	transportpb.EventType_EVENT_TYPE_CONFIG_APPLIED:    types.EventConfigApplied,
	transportpb.EventType_EVENT_TYPE_DNA_SYNCED:        types.EventDNASynced,
	transportpb.EventType_EVENT_TYPE_TASK_COMPLETED:    types.EventTaskCompleted,
	transportpb.EventType_EVENT_TYPE_TASK_FAILED:       types.EventTaskFailed,
	transportpb.EventType_EVENT_TYPE_ERROR:             types.EventError,
	transportpb.EventType_EVENT_TYPE_COMMAND_RECEIVED:  types.EventCommandReceived,
	transportpb.EventType_EVENT_TYPE_COMMAND_COMPLETED: types.EventCommandCompleted,
	transportpb.EventType_EVENT_TYPE_COMMAND_FAILED:    types.EventCommandFailed,
	// Issue #1997: reverse mapping for the wire-crossing events added above.
	transportpb.EventType_EVENT_TYPE_SCRIPT_COMPLETED:      types.EventScriptCompleted,
	transportpb.EventType_EVENT_TYPE_DNA_CHANGED:           types.EventDNAChanged,
	transportpb.EventType_EVENT_TYPE_RELAY_REQUEST:         types.EventRelayRequest,
	transportpb.EventType_EVENT_TYPE_UPGRADE_DOWNLOADED:    types.EventStewardUpgradeDownloaded,
	transportpb.EventType_EVENT_TYPE_UPGRADE_SWAPPED:       types.EventStewardUpgradeSwapped,
	transportpb.EventType_EVENT_TYPE_UPGRADE_COMMITTED:     types.EventStewardUpgradeCommitted,
	transportpb.EventType_EVENT_TYPE_UPGRADE_ROLLED_BACK:   types.EventStewardUpgradeRolledBack,
	transportpb.EventType_EVENT_TYPE_OBSERVE_SWEEP_REQUEST: types.EventObserveSweepRequest, // Issue #3104
}

// severityToProto maps semantic severity string to proto enum.
var severityToProto = map[string]transportpb.Severity{
	"info":     transportpb.Severity_SEVERITY_INFO,
	"warning":  transportpb.Severity_SEVERITY_WARNING,
	"error":    transportpb.Severity_SEVERITY_ERROR,
	"critical": transportpb.Severity_SEVERITY_CRITICAL,
}

// protoToSeverity maps proto enum to semantic severity string.
var protoToSeverity = map[transportpb.Severity]string{
	transportpb.Severity_SEVERITY_INFO:     "info",
	transportpb.Severity_SEVERITY_WARNING:  "warning",
	transportpb.Severity_SEVERITY_ERROR:    "error",
	transportpb.Severity_SEVERITY_CRITICAL: "critical",
}

func eventToProto(event *types.Event) *transportpb.Event {
	if event == nil {
		return nil
	}
	pb := &transportpb.Event{
		Id:        event.ID,
		Type:      eventTypeToProto[event.Type],
		StewardId: event.StewardID,
		TenantId:  event.TenantID,
		Timestamp: timestamppb.New(event.Timestamp),
		CommandId: event.CommandID,
		Severity:  severityToProto[event.Severity],
	}
	if len(event.Details) > 0 {
		pb.Details = interfaceMapToStringMap(event.Details)
	}
	return pb
}

func eventFromProto(pb *transportpb.Event) *types.Event {
	if pb == nil {
		return nil
	}
	event := &types.Event{
		ID:        pb.GetId(),
		Type:      protoToEventType[pb.GetType()],
		StewardID: pb.GetStewardId(),
		TenantID:  pb.GetTenantId(),
		Timestamp: protoTimestampToTime(pb.GetTimestamp()),
		CommandID: pb.GetCommandId(),
		Severity:  protoToSeverity[pb.GetSeverity()],
	}
	if len(pb.GetDetails()) > 0 {
		event.Details = stringMapToInterfaceMap(pb.GetDetails())
	}
	return event
}

// --- Heartbeat conversion ---

// heartbeatStatusToProto maps semantic HeartbeatStatus to proto enum.
var heartbeatStatusToProto = map[types.HeartbeatStatus]transportpb.StewardStatus{
	types.StatusHealthy:      transportpb.StewardStatus_STEWARD_STATUS_HEALTHY,
	types.StatusDegraded:     transportpb.StewardStatus_STEWARD_STATUS_DEGRADED,
	types.StatusError:        transportpb.StewardStatus_STEWARD_STATUS_ERROR,
	types.StatusDisconnected: transportpb.StewardStatus_STEWARD_STATUS_DISCONNECTED,
}

// protoToHeartbeatStatus maps proto enum to semantic HeartbeatStatus.
var protoToHeartbeatStatus = map[transportpb.StewardStatus]types.HeartbeatStatus{
	transportpb.StewardStatus_STEWARD_STATUS_HEALTHY:      types.StatusHealthy,
	transportpb.StewardStatus_STEWARD_STATUS_DEGRADED:     types.StatusDegraded,
	transportpb.StewardStatus_STEWARD_STATUS_ERROR:        types.StatusError,
	transportpb.StewardStatus_STEWARD_STATUS_DISCONNECTED: types.StatusDisconnected,
}

func heartbeatToProto(hb *types.Heartbeat) *transportpb.Heartbeat {
	if hb == nil {
		return nil
	}
	pb := &transportpb.Heartbeat{
		StewardId:       hb.StewardID,
		TenantId:        hb.TenantID,
		Status:          heartbeatStatusToProto[hb.Status],
		Timestamp:       timestamppb.New(hb.Timestamp),
		Version:         hb.Version,
		DnaHash:         hb.DNAHash,
		ActiveSessions:  hb.ActiveSessions,
		ConnectionState: hb.ConnectionState,
		LauncherVersion: hb.LauncherVersion,
		LauncherSha256:  hb.LauncherSHA256,

		LauncherChangeState:   hb.LauncherChangeState,
		LauncherChangeVersion: hb.LauncherChangeVersion,

		// The placement strings are made valid UTF-8: proto.Marshal rejects a
		// string field that is not, which would lose the whole heartbeat. The
		// reason can be built from raw command output.
		LauncherDeclaredVersion: strings.ToValidUTF8(hb.LauncherDeclaredVersion, ""),
		LauncherPlacementState:  strings.ToValidUTF8(hb.LauncherPlacementState, ""),
		LauncherPlacementError:  types.TruncateLauncherPlacementError(hb.LauncherPlacementError),
	}
	for _, r := range types.TruncateHealthReasons(hb.Reasons) {
		pb.Reasons = append(pb.Reasons, &transportpb.HealthReason{
			Component: r.Component,
			Code:      r.Code,
			Message:   r.Message,
		})
	}
	// Merge Metrics and DNAAggregateRoot into pb.Metrics.
	// DNAAggregateRoot is side-channelled through the Metrics map because the
	// transportpb.Heartbeat message cannot be regenerated in this build environment
	// (protoc is unavailable). This avoids manual rawDesc surgery while preserving
	// the field through the existing Metrics wire path (ADR-017 §7).
	var merged map[string]string
	if len(hb.Metrics) > 0 {
		merged = interfaceMapToStringMap(hb.Metrics)
	}
	if hb.DNAAggregateRoot != "" {
		if merged == nil {
			merged = make(map[string]string)
		}
		merged[types.HeartbeatMetricDNAAggregateRoot] = hb.DNAAggregateRoot
	}
	if hb.DNABulkRoot != "" {
		if merged == nil {
			merged = make(map[string]string)
		}
		merged[types.HeartbeatMetricDNABulkRoot] = hb.DNABulkRoot
	}
	if len(merged) > 0 {
		pb.Metrics = merged
	}
	return pb
}

func heartbeatFromProto(pb *transportpb.Heartbeat) *types.Heartbeat {
	if pb == nil {
		return nil
	}
	hb := &types.Heartbeat{
		StewardID:       pb.GetStewardId(),
		TenantID:        pb.GetTenantId(),
		Status:          protoToHeartbeatStatus[pb.GetStatus()],
		Timestamp:       protoTimestampToTime(pb.GetTimestamp()),
		Version:         pb.GetVersion(),
		DNAHash:         pb.GetDnaHash(),
		ActiveSessions:  pb.GetActiveSessions(),
		ConnectionState: pb.GetConnectionState(),
		LauncherVersion: pb.GetLauncherVersion(),
		LauncherSHA256:  pb.GetLauncherSha256(),

		LauncherChangeState:   pb.GetLauncherChangeState(),
		LauncherChangeVersion: pb.GetLauncherChangeVersion(),

		LauncherDeclaredVersion: pb.GetLauncherDeclaredVersion(),
		LauncherPlacementState:  pb.GetLauncherPlacementState(),
		// Re-truncate: the steward is untrusted.
		LauncherPlacementError: types.TruncateLauncherPlacementError(pb.GetLauncherPlacementError()),
	}
	if raw := pb.GetReasons(); len(raw) > 0 {
		// Re-truncate: the steward is untrusted. Bound the slice before copying.
		if len(raw) > types.MaxHealthReasons {
			raw = raw[:types.MaxHealthReasons]
		}
		reasons := make([]types.HealthReason, 0, len(raw))
		for _, r := range raw {
			reasons = append(reasons, types.HealthReason{
				Component: r.GetComponent(),
				Code:      r.GetCode(),
				Message:   r.GetMessage(),
			})
		}
		hb.Reasons = types.TruncateHealthReasons(reasons)
	}
	// Extract DNAAggregateRoot and DNABulkRoot from Metrics (side-channelled in
	// heartbeatToProto). Remaining Metrics are surfaced as hb.Metrics.
	if rawMetrics := pb.GetMetrics(); len(rawMetrics) > 0 {
		hb.DNAAggregateRoot = rawMetrics[types.HeartbeatMetricDNAAggregateRoot]
		hb.DNABulkRoot = rawMetrics[types.HeartbeatMetricDNABulkRoot]
		filtered := make(map[string]string, len(rawMetrics))
		for k, v := range rawMetrics {
			if k != types.HeartbeatMetricDNAAggregateRoot && k != types.HeartbeatMetricDNABulkRoot {
				filtered[k] = v
			}
		}
		if len(filtered) > 0 {
			hb.Metrics = stringMapToInterfaceMap(filtered)
		}
	}
	return hb
}

// --- Response conversion ---

func responseToProto(resp *types.Response) *transportpb.Response {
	if resp == nil {
		return nil
	}
	pb := &transportpb.Response{
		CommandId: resp.CommandID,
		StewardId: resp.StewardID,
		Success:   resp.Success,
		Message:   resp.Message,
		Timestamp: timestamppb.New(resp.Timestamp),
	}
	if len(resp.Details) > 0 {
		pb.Details = interfaceMapToStringMap(resp.Details)
	}
	return pb
}

func responseFromProto(pb *transportpb.Response) *types.Response {
	if pb == nil {
		return nil
	}
	resp := &types.Response{
		CommandID: pb.GetCommandId(),
		StewardID: pb.GetStewardId(),
		Success:   pb.GetSuccess(),
		Message:   pb.GetMessage(),
		Timestamp: protoTimestampToTime(pb.GetTimestamp()),
	}
	if len(pb.GetDetails()) > 0 {
		resp.Details = stringMapToInterfaceMap(pb.GetDetails())
	}
	return resp
}

// --- Map conversion helpers ---

// interfaceMapToStringMap converts map[string]interface{} to map[string]string.
// String values are kept as-is; non-string values are JSON-serialized.
func interfaceMapToStringMap(m map[string]interface{}) map[string]string {
	result := make(map[string]string, len(m))
	for k, v := range m {
		switch val := v.(type) {
		case string:
			result[k] = val
		default:
			data, err := json.Marshal(val)
			if err != nil {
				result[k] = fmt.Sprintf("%v", val)
			} else {
				result[k] = string(data)
			}
		}
	}
	return result
}

// stringMapToInterfaceMap converts map[string]string to map[string]interface{}.
// Values that are valid JSON are deserialized; plain strings are kept as-is.
func stringMapToInterfaceMap(m map[string]string) map[string]interface{} {
	result := make(map[string]interface{}, len(m))
	for k, v := range m {
		var parsed interface{}
		if err := json.Unmarshal([]byte(v), &parsed); err == nil {
			// Only use parsed value if it's not a plain string (avoids
			// double-wrapping strings that happen to be valid JSON like "true").
			if _, isString := parsed.(string); !isString {
				result[k] = parsed
				continue
			}
		}
		result[k] = v
	}
	return result
}

// SignedCommandToProto exports signedCommandToProto's wire-format conversion
// for pkg/controlplane/internaldelivery (Issue #3764), which needs to encode a
// SignedCommand the same way before forwarding it to a peer controller node —
// the peer's local SendCommand path decodes it with SignedCommandFromProto and
// must see byte-identical framing to what a directly connected steward would.
// The peer's SendCommand encodes the decoded command again; because the decode
// keeps the received strings in RawParams and the encoder sends RawParams
// unchanged, the steward receives the param strings the signing node sent.
func SignedCommandToProto(sc *types.SignedCommand) *transportpb.Command {
	return signedCommandToProto(sc)
}

// SignedCommandFromProto exports signedCommandFromProto for
// pkg/controlplane/internaldelivery (Issue #3764); see SignedCommandToProto.
func SignedCommandFromProto(pb *transportpb.Command) *types.SignedCommand {
	return signedCommandFromProto(pb)
}

// --- Timestamp helpers ---

func protoTimestampToTime(ts *timestamppb.Timestamp) time.Time {
	if ts == nil {
		return time.Time{}
	}
	return ts.AsTime()
}

// repairRequestToProto maps a RepairRequest to its wire form.
func repairRequestToProto(r types.RepairRequest) *transportpb.RepairRequest {
	return &transportpb.RepairRequest{
		RepairId:          r.RepairID,
		ApprovedLossCodes: append([]string(nil), r.ApprovedLossCodes...),
		LossDigest:        r.LossDigest,
		ExpiresAtUnix:     r.ExpiresAtUnix,
		Signature:         r.Signature,
		SignerChainPem:    r.SignerChainPEM,
	}
}

// repairRequestFromProto maps the wire RepairRequest back to its value form.
func repairRequestFromProto(pb *transportpb.RepairRequest) types.RepairRequest {
	return types.RepairRequest{
		RepairID:          pb.GetRepairId(),
		ApprovedLossCodes: append([]string(nil), pb.GetApprovedLossCodes()...),
		LossDigest:        pb.GetLossDigest(),
		ExpiresAtUnix:     pb.GetExpiresAtUnix(),
		Signature:         pb.GetSignature(),
		SignerChainPEM:    pb.GetSignerChainPem(),
	}
}

// RepairRequestToProto exports repairRequestToProto for cross-package round-trip tests.
func RepairRequestToProto(r types.RepairRequest) *transportpb.RepairRequest {
	return repairRequestToProto(r)
}

// RepairRequestFromProto exports repairRequestFromProto for cross-package round-trip tests.
func RepairRequestFromProto(pb *transportpb.RepairRequest) types.RepairRequest {
	return repairRequestFromProto(pb)
}

// --- Capability declaration ---

// LocalCapabilities returns the capabilities this build declares to the
// controller. Both sets are derived from the build, not listed: the command types
// are the wire numbers protoToCommandType maps to a Command this build handles,
// and the signing payload versions are the ones CommandSigningBytesVersion
// accepts, so a declaration cannot drift from what the code does. Features are
// the named behaviours of this build: FeatureLockedLibraryRun, because the
// steward command handler of this build runs a person-signed library run while
// locked, and FeaturePersonRunVerified, because it verifies a person's run
// signature on a library script while unlocked (Epic #6900). optional names the
// features that depend on how the client is set up, and is added to them.
func LocalCapabilities(stewardID string, optional ...string) types.StewardCapabilities {
	nums := make([]int32, 0, len(protoToCommandType))
	for pb := range protoToCommandType {
		nums = append(nums, int32(pb))
	}
	sort.Slice(nums, func(i, j int) bool { return nums[i] < nums[j] })
	return types.StewardCapabilities{
		StewardID:              stewardID,
		CommandTypes:           nums,
		SigningPayloadVersions: types.SupportedSigningPayloadVersions(),
		Features:               append([]string{types.FeatureLockedLibraryRun, types.FeaturePersonRunVerified}, optional...),
	}
}

// isKnownCommandTypeNumber reports whether n is a CommandType number of this
// build's wire enum (the unspecified zero value is not). A number outside it
// comes from a newer steward and is ignored when a declaration is recorded.
func isKnownCommandTypeNumber(n int32) bool {
	if n == 0 {
		return false
	}
	_, ok := transportpb.CommandType_name[n]
	return ok
}

// capabilitiesToProto maps a declaration to the wire ControlMessage payload.
func capabilitiesToProto(c *types.StewardCapabilities) *transportpb.StewardCapabilities {
	if c == nil {
		return nil
	}
	return &transportpb.StewardCapabilities{
		CommandTypes:           append([]int32(nil), c.CommandTypes...),
		SigningPayloadVersions: append([]uint32(nil), c.SigningPayloadVersions...),
		StewardId:              c.StewardID,
		Features:               append([]string(nil), c.Features...),
	}
}

// capabilitiesFromProto maps the wire declaration to its value form, unchanged:
// it is untrusted steward input, and the receiver validates the steward ID and
// normalises the lists (types.NormalizeCapabilityLists,
// types.NormalizeDeclaredFeatures).
func capabilitiesFromProto(pb *transportpb.StewardCapabilities) *types.StewardCapabilities {
	if pb == nil {
		return nil
	}
	return &types.StewardCapabilities{
		StewardID:              pb.GetStewardId(),
		CommandTypes:           append([]int32(nil), pb.GetCommandTypes()...),
		SigningPayloadVersions: append([]uint32(nil), pb.GetSigningPayloadVersions()...),
		Features:               append([]string(nil), pb.GetFeatures()...),
	}
}
