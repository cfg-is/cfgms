// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package types provides message types for the control plane communication layer.
//
// This package defines semantic message types for controller-steward communication,
// abstracting away transport-specific details (gRPC, WebSocket, etc.).
package types

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cfgis/cfgms/features/config/signature"
)

// CommandType defines the type of command being sent.
type CommandType string

const (
	// CommandSyncConfig requests configuration synchronization via data plane
	CommandSyncConfig CommandType = "sync_config"

	// CommandSyncDNA requests DNA synchronization via data plane
	CommandSyncDNA CommandType = "sync_dna"

	// CommandReconnect instructs the steward to reconnect to the controller (HA failover)
	CommandReconnect CommandType = "reconnect"

	// CommandExecuteScript runs a script on the steward via the script module executor.
	// Params: script_content (base64), shell, execution_id, timeout_seconds, execution_context.
	CommandExecuteScript CommandType = "execute_script"

	// CommandRelayResponse carries the controller's HTTP response back to the steward
	// relay goroutine. Params: execution_id, sequence, status (int), headers (map), body (base64).
	CommandRelayResponse CommandType = "relay_response"

	// CommandPushSigningCert pushes the controller's current signing certificate to
	// the steward so it can refresh its in-memory verifier without reconnecting.
	// Params: cert_pem (base64-encoded PEM certificate). Idempotent — same
	// fingerprint triggers no disk write on the steward side. (Issue #1817)
	CommandPushSigningCert CommandType = "push_signing_cert"

	// CommandAdvertiseTransportAddress tells a steward the controller's configured
	// transport address (host:port). The controller sends it on every steward
	// connect; it is controller-originated and signed. Params: transport_address
	// (string, see ParamTransportAddress). A steward that does not know the command
	// ignores it.
	CommandAdvertiseTransportAddress CommandType = "advertise_transport_address"

	// CommandPushStewardBinary instructs the steward to download a new binary from the
	// controller, verify its SHA-256 digest and Ed25519 publisher signature, enforce
	// version monotonicity and revocation, invoke the launcher swap subcommand, and
	// restart via the OS service manager. (Epic #1930, Issue #1943)
	// Params: version (string), download_url (string), sha256 (string),
	// platform (string), arch (string), publisher (string), bundle_signature ([]byte base64).
	CommandPushStewardBinary CommandType = "push_steward_binary"

	// CommandOpenTerminal instructs the steward to dial the controller's Terminal RPC
	// and bridge the stream to a local PTY for an interactive admin session. (Issue #2760)
	// Params: session_id (string), shell (string), cols (int32), rows (int32).
	CommandOpenTerminal CommandType = "open_terminal"

	// CommandStewardAction instructs the steward to perform one verb from a closed
	// allowlist (service.start, service.stop, service.restart) against a typed target,
	// authorized by an operator-signed envelope. (Issue #4623)
	// Params: execution_id, verb, target_kind, target_name, parameters (string map),
	// plus the operator envelope keys (targets, nonce, expires_at, signature fields).
	CommandStewardAction CommandType = "steward_action"

	// CommandObserveModules pushes the controller's resolved observe-module set to the steward
	// in response to an EventObserveSweepRequest. (Issue #3104, ADR-024 Amendment 1 §3)
	// Params: "modules" (JSON array of ObserveModuleSpec: {name, kind}).
	CommandObserveModules CommandType = "observe_modules"
)

// ParamTransportAddress is the single param key of CommandAdvertiseTransportAddress:
// the controller's transport address as a host:port string.
const ParamTransportAddress = "transport_address"

// ObserveModuleSpec identifies a module+kind pair resolved by the controller for
// Tier-2 whole-domain observation (Issue #3104, ADR-024 Amendment 1 §3).
// Carried in CommandObserveModules params as a JSON array under "modules".
type ObserveModuleSpec struct {
	Name string `json:"name"` // module name (e.g. "hyperv")
	Kind string `json:"kind"` // ownership kind for fragment assembly (e.g. "hyperv")

	// PerObject marks a module whose owned kind has one fragment per managed
	// object (e.g. directory objects) rather than one per host. The controller
	// copies it from the module manifest's owns entry; the steward routes such
	// fragments through the bulk lane.
	PerObject bool `json:"per_object,omitempty"`
}

// SYNC_DNA bulk-lane request parameters. The three modes are mutually exclusive
// and a command carries at most one "bulk" value.
//
//   - bulk=buckets: reply with the 256 bucket roots.
//   - bulk=manifest plus buckets=<json list of bucket numbers>: reply with
//     (fragment_id, fragment_hash) entries for those buckets.
//   - bulk=fragments plus fragment_ids=<json list>: reply with those fragments
//     as a delta.
const (
	// SyncDNAParamBulk selects the bulk-lane mode.
	SyncDNAParamBulk = "bulk"
	// SyncDNAParamBuckets carries a JSON list of bucket numbers (bulk=manifest).
	SyncDNAParamBuckets = "buckets"
	// SyncDNAParamFragmentIDs carries a JSON list of fragment IDs (bulk=fragments).
	SyncDNAParamFragmentIDs = "fragment_ids"

	// SyncDNABulkBuckets requests the 256 bucket roots.
	SyncDNABulkBuckets = "buckets"
	// SyncDNABulkManifest requests the manifest entries of the listed buckets.
	SyncDNABulkManifest = "manifest"
	// SyncDNABulkFragments requests the listed fragments as a delta.
	SyncDNABulkFragments = "fragments"
)

// HeartbeatMetricDNABulkRoot is the heartbeat Metrics side-channel key carrying
// Heartbeat.DNABulkRoot, alongside HeartbeatMetricDNAAggregateRoot.
const (
	HeartbeatMetricDNAAggregateRoot = "dna_aggregate_root"
	HeartbeatMetricDNABulkRoot      = "dna_bulk_root"
)

// Command represents a command sent from controller to steward.
//
// Commands are delivered via the control plane and typically trigger
// actions on the steward (execute task, sync config, etc.).
type Command struct {
	// ID is a unique identifier for this command
	ID string `json:"id"`

	// Type specifies what type of command this is
	Type CommandType `json:"type"`

	// StewardID identifies the target steward (empty for broadcasts)
	StewardID string `json:"steward_id,omitempty"`

	// TenantID identifies the tenant (for broadcast filtering)
	TenantID string `json:"tenant_id,omitempty"`

	// Timestamp when the command was created
	Timestamp time.Time `json:"timestamp"`

	// Params contains command-specific parameters
	Params map[string]interface{} `json:"params,omitempty"`

	// Term is the Raft term at which this command was published (#3390, ADR-029 Decision 5).
	// Zero means the term was not stamped: either the controller predates fencing, or the
	// command was emitted by a path that bypasses commands.Publisher (see the controller
	// operating model's "Outbound Command Contract" section for the exact list).
	// Enforcement on the steward side is added in #3436.
	//
	// Covered by the command signature only under SigningPayloadV2; a v1-signed
	// command's term is transport-trusted. See commandSigningPayload.
	Term uint64 `json:"term,omitempty"`

	// SigningPayloadVersion names the signing-payload version the signer used
	// (#5174). Zero means SigningPayloadV1. A verifier must never treat an absent
	// value as a newer version.
	SigningPayloadVersion uint32 `json:"signing_payload_version,omitempty"`

	// SignerChainPEM is the PEM chain of the certificate that signed the command,
	// for hosts that verify operator actions against a baked fingerprint list. It
	// is transport metadata outside the signed payload: a verifier must validate
	// the chain itself and never trust it because it arrived.
	SignerChainPEM []byte `json:"signer_chain_pem,omitempty"`
}

// RepairRequest is the controller's request that a locked steward repair itself.
// The steward link only receives and hands it on; checking Signature against
// SignerChainPEM and the approved-loss list belongs to the repair handler.
type RepairRequest struct {
	// RepairID identifies the repair; the handler uses it to reject a replay.
	RepairID string `json:"repair_id"`

	// ApprovedLossCodes lists the local-data losses the operator approved.
	ApprovedLossCodes []string `json:"approved_loss_codes,omitempty"`

	// LossDigest binds the approval to the loss list that was shown.
	LossDigest string `json:"loss_digest,omitempty"`

	// ExpiresAtUnix is the Unix second after which the request must be refused.
	ExpiresAtUnix int64 `json:"expires_at_unix,omitempty"`

	// Signature signs the request; verified by the repair handler.
	Signature []byte `json:"signature,omitempty"`

	// SignerChainPEM is the PEM chain of the signer's certificate.
	SignerChainPEM []byte `json:"signer_chain_pem,omitempty"`
}

// EventType defines the type of event being reported.
type EventType string

const (
	// EventConfigApplied indicates configuration was successfully applied
	EventConfigApplied EventType = "config_applied"

	// EventDNASynced indicates DNA was successfully synchronized
	EventDNASynced EventType = "dna_synced"

	// EventTaskCompleted indicates a task completed successfully
	EventTaskCompleted EventType = "task_completed"

	// EventTaskFailed indicates a task failed
	EventTaskFailed EventType = "task_failed"

	// EventError indicates an error occurred
	EventError EventType = "error"

	// EventCommandReceived indicates command was received and processing started
	EventCommandReceived EventType = "command_received"

	// EventCommandCompleted indicates command completed successfully
	EventCommandCompleted EventType = "command_completed"

	// EventCommandFailed indicates command failed
	EventCommandFailed EventType = "command_failed"

	// EventDNAChanged indicates DNA attributes changed
	EventDNAChanged EventType = "dna_changed"

	// EventScriptCompleted indicates an execute_script command finished running.
	// The exit code may be non-zero; this event is emitted regardless of exit code.
	EventScriptCompleted EventType = "script_completed"

	// EventRelayRequest is published by the steward to relay a script's REST API
	// call to the controller. Details carry method, path, headers, body, execution_id,
	// and a per-execution sequence number for correlation.
	EventRelayRequest EventType = "relay_request"

	// EventStewardUpgradeDispatched is published by the controller when it fans out
	// CommandPushStewardBinary to a steward. (Epic #1930)
	EventStewardUpgradeDispatched EventType = "steward.upgrade.dispatched"

	// EventStewardUpgradeDownloaded is published by the steward when the binary
	// download completes and the SHA-256 digest and Ed25519 publisher signature
	// are verified. (Epic #1930, Issue #1943)
	EventStewardUpgradeDownloaded EventType = "steward.upgrade.downloaded"

	// EventStewardUpgradeSwapped is published by the steward immediately before
	// invoking the launcher swap subcommand. (Epic #1930, Issue #1943)
	EventStewardUpgradeSwapped EventType = "steward.upgrade.swapped"

	// EventStewardUpgradeCommitted is published by the steward on first reconnect
	// after restart with the new binary. (Epic #1930, Issue #1943)
	EventStewardUpgradeCommitted EventType = "steward.upgrade.committed"

	// EventStewardUpgradeRolledBack is published by the steward when the launcher
	// auto-rolled-back to the previous version after the new binary failed its
	// startup window. (Epic #1930, Issue #1943)
	EventStewardUpgradeRolledBack EventType = "steward.upgrade.rolled_back"

	// EventObserveSweepRequest initiates a Tier-2 whole-domain observe sweep. The steward
	// sends this event carrying its baseline DNA; the controller resolves the observe-module
	// set and responds with CommandObserveModules. (Issue #3104, ADR-024 Amendment 1 §3)
	// Details keys: "baseline_dna" (map[string]string JSON).
	EventObserveSweepRequest EventType = "observe_sweep_request"
)

// Event represents an event published from steward to controller.
//
// Events notify the controller of steward state changes, command results,
// and other significant occurrences.
type Event struct {
	// ID is a unique identifier for this event
	ID string `json:"id"`

	// Type specifies what type of event this is
	Type EventType `json:"type"`

	// StewardID identifies which steward sent this event
	StewardID string `json:"steward_id"`

	// TenantID identifies the tenant
	TenantID string `json:"tenant_id,omitempty"`

	// Timestamp when the event was created
	Timestamp time.Time `json:"timestamp"`

	// CommandID references the command this event relates to (if applicable)
	CommandID string `json:"command_id,omitempty"`

	// Details contains event-specific information
	Details map[string]interface{} `json:"details,omitempty"`

	// Severity indicates event importance (info, warning, error)
	Severity string `json:"severity,omitempty"`
}

// HeartbeatStatus defines steward health status.
type HeartbeatStatus string

const (
	// StatusHealthy indicates steward is operating normally
	StatusHealthy HeartbeatStatus = "healthy"

	// StatusDegraded indicates steward is operational but with issues
	StatusDegraded HeartbeatStatus = "degraded"

	// StatusError indicates steward has errors but is still running
	StatusError HeartbeatStatus = "error"

	// StatusDisconnected indicates steward disconnected (sent via LWT)
	StatusDisconnected HeartbeatStatus = "disconnected"
)

// Heartbeat represents a periodic health check from steward to controller.
//
// Heartbeats allow the controller to monitor steward connectivity and health.
// If heartbeats stop, the controller can detect failures and take action.
type Heartbeat struct {
	// StewardID identifies which steward sent this heartbeat
	StewardID string `json:"steward_id"`

	// PeerSerial is the serial of the client certificate that authenticated the
	// stream the heartbeat arrived on. The controller stamps it on receipt; it is
	// never read from the wire (json:"-"), so a steward cannot claim a serial.
	PeerSerial string `json:"-"`

	// TenantID identifies the tenant
	TenantID string `json:"tenant_id,omitempty"`

	// Status indicates current health status
	Status HeartbeatStatus `json:"status"`

	// Timestamp when the heartbeat was created
	Timestamp time.Time `json:"timestamp"`

	// Metrics contains optional health metrics
	Metrics map[string]interface{} `json:"metrics,omitempty"`

	// Version is the steward software version
	Version string `json:"version,omitempty"`

	// DNAHash is a deterministic SHA-256 hash of the steward's current DNA attributes.
	// The controller records it for status output. It is not what the controller
	// compares to decide a full sync: see DNAAggregateRoot.
	// Empty for older stewards that do not send it.
	DNAHash string `json:"dna_hash,omitempty"`

	// DNAAggregateRoot is the Merkle-style aggregate root over the steward's current
	// host fragment manifest (ADR-017 §6). The controller compares it with the
	// aggregate root of the host fragments it last received in a full sync and
	// sends CommandSyncDNA to request a full sync when the two differ. It is also
	// the root the partial-sync protocol checks against the stored manifest
	// (ADR-017 §7).
	// Empty for stewards without a fragment-capable collector; a heartbeat with
	// an empty or malformed root never requests a full sync.
	DNAAggregateRoot string `json:"dna_aggregate_root,omitempty"`

	// DNABulkRoot is the aggregate root over the steward's per-object (bulk-lane)
	// fragments. Empty means the steward has no bulk fragments; older stewards
	// never set it.
	DNABulkRoot string `json:"dna_bulk_root,omitempty"`

	// ActiveSessions is the number of active control-channel streams the steward holds.
	// Value is 1 when connected, 0 otherwise.
	ActiveSessions int32 `json:"active_sessions,omitempty"`

	// ConnectionState is the steward's current connection state string.
	// Values: "connected", "disconnected", "connecting", "reconnecting".
	ConnectionState string `json:"connection_state,omitempty"`

	// Reasons are the machine-readable reasons the steward is not healthy.
	// Empty when healthy. Steward-controlled, so untrusted at the controller:
	// bounded by TruncateHealthReasons on send and on receive.
	Reasons []HealthReason `json:"reasons,omitempty"`

	// LauncherVersion is the build version of the launcher supervising the
	// steward. Empty for a steward that is not launcher-managed, under a
	// launcher that predates reporting it, and from older stewards.
	// Steward-controlled, so untrusted at the controller.
	LauncherVersion string `json:"launcher_version,omitempty"`

	// LauncherSHA256 is the lowercase hex SHA-256 of the launcher binary. Empty
	// for a steward that is not launcher-managed, when the binary could not be
	// read, and from older stewards. Steward-controlled, so untrusted at the
	// controller.
	LauncherSHA256 string `json:"launcher_sha256,omitempty"`

	// LauncherChangeState is the state of the most recent launcher change on the
	// steward: "pending", "committed" or "rolled_back". Empty when there is none,
	// for a steward that is not launcher-managed and from older stewards.
	// Steward-controlled, so untrusted at the controller.
	LauncherChangeState string `json:"launcher_change_state,omitempty"`

	// LauncherChangeVersion is the target version of that change. Empty when
	// LauncherChangeState is empty. Steward-controlled, so untrusted at the
	// controller.
	LauncherChangeVersion string `json:"launcher_change_version,omitempty"`

	// LauncherDeclaredVersion is the steward.upgrade.desired_launcher_version
	// in the last config this steward applied, sent with an "ok" or "failed"
	// LauncherPlacementState; empty otherwise and from older stewards.
	// Steward-controlled, so untrusted at the controller.
	LauncherDeclaredVersion string `json:"launcher_declared_version,omitempty"`

	// LauncherPlacementState reports whether placing the declared launcher
	// failed: "" when not reported (older stewards, no config applied yet by
	// this process, or no launcher convergence run in this process has judged
	// the declared version yet, as after a restart or a change of
	// declaration; the controller keeps what it stored), "none" when no
	// launcher version is declared, "ok" when a run found the declared
	// launcher running, a change pending or placed it, and "failed" when
	// placing it failed or cannot run here. Steward-controlled, so untrusted
	// at the controller.
	LauncherPlacementState string `json:"launcher_placement_state,omitempty"`

	// LauncherPlacementError is why the placement failed, only with "failed":
	// a fixed phrase, valid UTF-8, at most MaxLauncherPlacementErrorLen bytes.
	// Steward-controlled, so untrusted at the controller.
	LauncherPlacementError string `json:"launcher_placement_error,omitempty"`
}

// Launcher placement states a steward reports in a heartbeat.
const (
	LauncherPlacementNone   = "none"
	LauncherPlacementOK     = "ok"
	LauncherPlacementFailed = "failed"
)

// Limits on HealthReason content. Reasons are untrusted input at the controller.
const (
	MaxHealthReasons          = 16
	MaxHealthReasonComponent  = 64
	MaxHealthReasonCode       = 64
	MaxHealthReasonMessageLen = 256
)

// MaxLauncherPlacementErrorLen bounds Heartbeat.LauncherPlacementError. The
// reason is untrusted input at the controller.
const MaxLauncherPlacementErrorLen = 256

// TruncateLauncherPlacementError makes a launcher placement error valid UTF-8
// (invalid bytes, as raw command output in a non-UTF-8 code page can carry,
// are dropped) and cuts it to MaxLauncherPlacementErrorLen bytes without
// splitting a rune. A heartbeat string field that is not valid UTF-8 fails
// protobuf marshalling, so the whole heartbeat would be lost.
func TruncateLauncherPlacementError(s string) string {
	return truncateUTF8(strings.ToValidUTF8(s, ""), MaxLauncherPlacementErrorLen)
}

// HealthReason explains one reason a steward reports a non-healthy status.
// Message must be a fixed or sanitized string: never secrets, file contents or tokens.
type HealthReason struct {
	Component string `json:"component"`
	Code      string `json:"code"`
	Message   string `json:"message,omitempty"`
}

// Tamper reason codes. This is the single definition; consumers import these
// and never redefine them.
const (
	ReasonCodeTamperDataDir         = "tamper.data_dir"
	ReasonCodeTamperTrustDowngrade  = "tamper.trust_downgrade"
	ReasonCodeTamperCAMismatch      = "tamper.ca_mismatch"
	ReasonCodeTamperSecurityProfile = "tamper.security_profile"
)

// Control connection reason component and code. The connection codes a steward
// can report are in the block below.
const (
	// ComponentControlConnection is the reason component of the control connection.
	ComponentControlConnection = "control_connection"
	// ReasonCodeConnectionUnknown: no reason is known for the missing connection.
	ReasonCodeConnectionUnknown = "connection.unknown"
)

// Control connection failure codes: why one attempt of a steward to open its
// control connection failed. This is the single definition.
const (
	// ReasonCodeConnectionAddressUnusable: the address has no valid host and
	// port, or its host is an unspecified IP.
	ReasonCodeConnectionAddressUnusable = "connection.address_unusable"
	// ReasonCodeConnectionNameLookupFailed: the host name did not resolve.
	ReasonCodeConnectionNameLookupFailed = "connection.name_lookup_failed"
	// ReasonCodeConnectionNoAnswer: the attempt timed out.
	ReasonCodeConnectionNoAnswer = "connection.no_answer"
	// ReasonCodeConnectionRefused: the operating system reported a refusal.
	ReasonCodeConnectionRefused = "connection.refused"
	// ReasonCodeConnectionNetworkUnreachable: the device has no route to the address.
	ReasonCodeConnectionNetworkUnreachable = "connection.network_unreachable"
	// ReasonCodeConnectionBlockedOnDevice: the device did not permit the send.
	ReasonCodeConnectionBlockedOnDevice = "connection.blocked_on_device"
	// ReasonCodeConnectionCertificateUntrusted: the server certificate is from
	// an authority the steward does not trust.
	ReasonCodeConnectionCertificateUntrusted = "connection.certificate_untrusted"
	// ReasonCodeConnectionCertificateName: the server certificate is for another name.
	ReasonCodeConnectionCertificateName = "connection.certificate_name"
	// ReasonCodeConnectionCertificateExpired: the server certificate is outside
	// its validity period.
	ReasonCodeConnectionCertificateExpired = "connection.certificate_expired"
	// ReasonCodeConnectionCertificateRefused: the controller refused the
	// steward's certificate.
	ReasonCodeConnectionCertificateRefused = "connection.certificate_refused"
	// ReasonCodeConnectionIdentityRefused: the controller refused the steward's
	// identity on the control stream.
	ReasonCodeConnectionIdentityRefused = "connection.identity_refused"
	// ReasonCodeConnectionFailed: any other failure.
	ReasonCodeConnectionFailed = "connection.failed"
)

// Locked-tools reason codes. A locked steward still runs operator-signed actions
// that verify against a root whose fingerprint is baked into the binary; these
// codes say why it refused one. This is the single definition. None is a tamper
// code: the host is already locked, and these describe the operator-action path.
const (
	// HealthComponentLockedTools is the health-reason component the codes below
	// are reported under.
	HealthComponentLockedTools = "locked_tools"

	// ReasonCodeLockedNoBakedRoot: this binary has no baked controller root.
	ReasonCodeLockedNoBakedRoot = "locked_tools.no_baked_root"
	// ReasonCodeLockedBakedRootMalformed: the baked value is not a valid list.
	ReasonCodeLockedBakedRootMalformed = "locked_tools.baked_root_malformed"
	// ReasonCodeLockedRootMismatch: a presented chain's root matches no baked root.
	ReasonCodeLockedRootMismatch = "locked_tools.root_mismatch"
	// ReasonCodeLockedLinkNotAnchored: the server certificate of the stream a
	// command arrived on does not chain to the command's baked root.
	ReasonCodeLockedLinkNotAnchored = "locked_tools.link_not_anchored"
	// ReasonCodeLockedRevocationStale: no revocation manifest verified against the
	// baked root is fresh enough to authorize an operator action.
	ReasonCodeLockedRevocationStale = "locked_tools.revocation_stale"
)

// Repair reason codes. This is the single definition; the steward emits the loss,
// progress and failure codes, the controller emits none of them and N7 emits
// repair.contested. None is a tamper code: the host is already locked and these
// describe a repair of it. Each outcome reason carries the repair_id in its
// Message field (the S1 caps and sanitizing apply to it like any reason).
const (
	// HealthComponentRepair is the health-reason component the codes below are
	// reported under.
	HealthComponentRepair = "repair"

	// Loss risk: the repair would discard this local data, so the operator must
	// approve exactly the loss set the steward reports.
	ReasonCodeRepairLossLocalLogs     = "repair.loss.local_logs"
	ReasonCodeRepairLossActionHistory = "repair.loss.action_history"

	// Progress.
	ReasonCodeRepairRunning   = "repair.running"
	ReasonCodeRepairCompleted = "repair.completed"

	// Failure. The steward stays tampered and nothing retries on its own.
	ReasonCodeRepairFailed           = "repair.failed"
	ReasonCodeRepairRefusedDataLoss  = "repair.refused_data_loss"
	ReasonCodeRepairLossSetChanged   = "repair.loss_set_changed"
	ReasonCodeRepairNotLocked        = "repair.not_locked"
	ReasonCodeRepairFaultPersists    = "repair.fault_persists"
	ReasonCodeRepairSignatureInvalid = "repair.signature_invalid"
	ReasonCodeRepairAnchorUntrusted  = "repair.anchor_untrusted"

	// ReasonCodeRepairContested is emitted when a repaired identity is also in
	// use somewhere else (N7).
	ReasonCodeRepairContested = "repair.contested"
)

// IsRepairLossCode reports whether code is exactly one of the loss-risk codes.
func IsRepairLossCode(code string) bool {
	switch code {
	case ReasonCodeRepairLossLocalLogs, ReasonCodeRepairLossActionHistory:
		return true
	}
	return false
}

// IsRepairFailureCode reports whether code is exactly one of the failure codes a
// steward reports when a repair did not happen.
func IsRepairFailureCode(code string) bool {
	switch code {
	case ReasonCodeRepairFailed,
		ReasonCodeRepairRefusedDataLoss,
		ReasonCodeRepairLossSetChanged,
		ReasonCodeRepairNotLocked,
		ReasonCodeRepairFaultPersists,
		ReasonCodeRepairSignatureInvalid,
		ReasonCodeRepairAnchorUntrusted:
		return true
	}
	return false
}

// LossDigest binds a repair approval to the loss list that was shown: the
// lowercase hex SHA-256 of the sorted codes joined with a newline. The empty
// set has a fixed digest (the SHA-256 of the empty string). The controller signs
// it into the RepairRequest and the steward recomputes it from its own loss set.
func LossDigest(codes []string) string {
	sorted := append([]string(nil), codes...)
	sort.Strings(sorted)
	sum := sha256.Sum256([]byte(strings.Join(sorted, "\n")))
	return hex.EncodeToString(sum[:])
}

// RepairSigningPayload is the exact byte string the controller signs for a
// RepairRequest: the steward the request is for, the repair ID, the loss digest
// and the expiry, so a request cannot be replayed to another steward or have its
// approval or expiry changed in transit.
func RepairSigningPayload(stewardID, repairID, lossDigest string, expiresAtUnix int64) []byte {
	return []byte("cfgms-repair-request-v1\n" + stewardID + "\n" + repairID + "\n" +
		lossDigest + "\n" + strconv.FormatInt(expiresAtUnix, 10))
}

// RepairRotationProofDigest is the 32-byte digest both the old and the new
// identity key sign when a steward completes a repair: the steward ID, the repair
// ID, the new public key and the CSR. Each field is length-prefixed so no two
// field sets share a digest.
func RepairRotationProofDigest(stewardID, repairID string, newIdentityKeyPub []byte, csrPEM string) []byte {
	h := sha256.New()
	h.Write([]byte("cfgms-repair-rotate-v1"))
	for _, f := range [][]byte{[]byte(stewardID), []byte(repairID), newIdentityKeyPub, []byte(csrPEM)} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		h.Write(n[:])
		h.Write(f)
	}
	return h.Sum(nil)
}

// ReasonCodeTamperLocked reports that the controller told this host it is locked. It
// is not a tamper code: it names no local fault, so it never locks a steward.
const ReasonCodeTamperLocked = "tamper.locked"

// IsTamperCode reports whether code is exactly one of the defined tamper codes.
// It is an exact-set check: an unknown "tamper.*" code is not a tamper code.
func IsTamperCode(code string) bool {
	switch code {
	case ReasonCodeTamperDataDir,
		ReasonCodeTamperTrustDowngrade,
		ReasonCodeTamperCAMismatch,
		ReasonCodeTamperSecurityProfile:
		return true
	}
	return false
}

// TruncateHealthReasons returns a copy of reasons with at most MaxHealthReasons
// entries and every field cut to its byte cap on a UTF-8 boundary. Returns nil
// for an empty input.
func TruncateHealthReasons(reasons []HealthReason) []HealthReason {
	if len(reasons) == 0 {
		return nil
	}
	n := len(reasons)
	if n > MaxHealthReasons {
		n = MaxHealthReasons
	}
	out := make([]HealthReason, n)
	for i := 0; i < n; i++ {
		out[i] = HealthReason{
			Component: truncateUTF8(reasons[i].Component, MaxHealthReasonComponent),
			Code:      truncateUTF8(reasons[i].Code, MaxHealthReasonCode),
			Message:   truncateUTF8(reasons[i].Message, MaxHealthReasonMessageLen),
		}
	}
	return out
}

// truncateUTF8 cuts s to at most max bytes without splitting a rune.
func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// Response represents a command response/acknowledgment.
//
// Responses provide synchronous feedback about command acceptance/rejection.
// They are distinct from Events which provide asynchronous progress updates.
type Response struct {
	// CommandID references the command this responds to
	CommandID string `json:"command_id"`

	// StewardID identifies which steward sent this response
	StewardID string `json:"steward_id"`

	// Success indicates if the command was accepted
	Success bool `json:"success"`

	// Message provides human-readable response details
	Message string `json:"message,omitempty"`

	// Timestamp when the response was created
	Timestamp time.Time `json:"timestamp"`

	// Details contains response-specific data
	Details map[string]interface{} `json:"details,omitempty"`
}

// ApplyOutcomeRecord captures the result of applying a single resource during
// a configuration push (ADR-022 §6, Issue #3375).
//
// One record is emitted per resource in the execution report. The record rides
// Event.Details["apply_outcomes"] alongside the existing "modules" key; it is
// never a replacement for the per-module ModuleStatus aggregation.
type ApplyOutcomeRecord struct {
	// ResourceID is the steward-local resource identifier (e.g. "vm:myvm").
	// Controller-side EID resolution prefixes host:<peerHostAuthority>/ to produce
	// the fleet-global address — the steward never performs that step.
	ResourceID string `json:"resource_id"`

	// ModuleName is the module that managed this resource.
	ModuleName string `json:"module_name"`

	// Status is the outcome classification: "applied", "partial", "retry_exhausted",
	// or "failed". "retry_exhausted" (Issue #3803) is a known, already-explained gate —
	// a bounded auto-retry used up its attempt budget and needs an operator — distinct
	// from "failed", which is an unclassified convergence failure.
	// Derived from the executor's ResourceStatus at the controller side.
	Status string `json:"status"`

	// Error contains the per-resource error detail when Status is "failed" or
	// "retry_exhausted"; for a resource whose module did not load it is the load
	// reason. Empty on success.
	Error string `json:"error,omitempty"`

	// Operation is the write operation the module reported for this record
	// (e.g. "create_user"). Empty when the module reports none.
	Operation string `json:"operation,omitempty"`

	// Changed is true when the module completed the write named by Operation.
	Changed bool `json:"changed,omitempty"`

	// Timestamp is when this resource's execution completed.
	Timestamp time.Time `json:"timestamp"`
}

// ModuleStatus represents the execution status of a single module.
//
// Used in ConfigStatusReport to provide per-module execution details
// after configuration application.
type ModuleStatus struct {
	// Name is the module name
	Name string `json:"name"`

	// Status indicates success/failure (OK, ERROR, WARNING)
	Status string `json:"status"`

	// Message contains human-readable status description
	Message string `json:"message"`

	// Timestamp when the module finished executing
	Timestamp time.Time `json:"timestamp"`

	// Details contains module-specific execution details
	Details map[string]interface{} `json:"details,omitempty"`
}

// ConfigStatusReport represents a detailed configuration status report from steward.
//
// This provides module-level execution details for MSP visibility,
// published as an Event via the control plane after configuration application.
type ConfigStatusReport struct {
	// StewardID identifies which steward sent this report
	StewardID string `json:"steward_id"`

	// ConfigVersion is the version of the configuration that was applied
	ConfigVersion string `json:"config_version"`

	// Status is the overall status (OK, ERROR, WARNING)
	Status string `json:"status"`

	// Message contains overall status message
	Message string `json:"message"`

	// Modules contains per-module execution status
	Modules map[string]ModuleStatus `json:"modules"`

	// ApplyOutcomes contains per-resource apply-outcome records (ADR-022 §6, Issue #3375).
	// One entry per executed resource; rides Event.Details["apply_outcomes"] on the wire.
	ApplyOutcomes []ApplyOutcomeRecord `json:"apply_outcomes,omitempty"`

	// Timestamp when the report was created
	Timestamp time.Time `json:"timestamp"`

	// ExecutionTimeMs is how long the configuration took to apply (milliseconds)
	ExecutionTimeMs int64 `json:"execution_time_ms,omitempty"`
}

// SignedCommand wraps a Command with a cryptographic signature for authenticated delivery.
//
// The Signature field contains the signature over CommandSigningBytes(Command, rawParams).
// The inner Command stays a pure value type; the wire envelope is SignedCommand.
// Verification happens in the steward handler before dispatch.
type SignedCommand struct {
	// Command is the inner command value.
	Command Command `json:"command"`

	// Signature is the cryptographic signature over CommandSigningBytes(Command, rawParams).
	// Nil when the controller is not configured with a signer (unsecured mode).
	Signature *signature.ConfigSignature `json:"signature,omitempty"`

	// RawParams holds the proto-wire string map of Command.Params, set by the gRPC
	// transport on receive. Signature verification uses it to avoid round-trip type
	// mutations from stringMapToInterfaceMap. When a received command is sent on
	// (a peer node forwarding it to its steward), the gRPC encoder sends RawParams
	// unchanged as the wire params, so code that changes Command.Params of a
	// received command must clear RawParams. Never serialised to JSON.
	RawParams map[string]string `json:"-"`

	// UnmappedWireType is non-nil when the gRPC transport decoded a command whose
	// wire type enum this build has no mapping for (a newer peer's command type, or
	// COMMAND_TYPE_UNSPECIFIED); it holds the raw enum number. Command.Type is then
	// empty and the signed type string is unknown, so the command cannot be verified
	// and the steward refuses it as unsupported. Never transmitted on the wire or
	// serialised to JSON.
	UnmappedWireType *int32 `json:"-"`

	// Position is the command's place in the order of its control stream, set by the
	// provider on receipt. It is nil for a command that no provider received and for
	// one received in report-only, where no push is accepted. Never transmitted on the
	// wire or serialised to JSON.
	Position *StreamPosition `json:"-"`

	// SignerChainPEM is the controller's signer certificate chain, with the root
	// as the last element, set at signing time. The gRPC provider strips it unless
	// the target steward is locked down, so unlocked traffic is unchanged on the
	// wire. It is outside the signed payload; the receiver validates it itself.
	SignerChainPEM []byte `json:"signer_chain_pem,omitempty"`
}

// StreamPosition orders a received command against the push_signing_cert commands of
// its control stream. The provider's receive loop sets it, because commands are handed
// to the handler concurrently and the stream order is lost from then on. The methods
// accept a nil receiver.
type StreamPosition struct {
	earlierEnded <-chan struct{}
	endPush      func()
}

var noEarlierPush = func() <-chan struct{} {
	ended := make(chan struct{})
	close(ended)
	return ended
}()

// NewStreamPosition returns a position. earlierEnded is closed when every push that came
// before the command has ended; nil means there is none. endPush ends the command's own
// place and must be safe to call more than once; it is nil for a command that is no push.
func NewStreamPosition(earlierEnded <-chan struct{}, endPush func()) *StreamPosition {
	return &StreamPosition{earlierEnded: earlierEnded, endPush: endPush}
}

// EarlierPushesEnded returns a channel that is closed when every push that came before
// the command on the stream has ended: applied, failed or refused. It is never nil.
func (p *StreamPosition) EarlierPushesEnded() <-chan struct{} {
	if p == nil || p.earlierEnded == nil {
		return noEarlierPush
	}
	return p.earlierEnded
}

// EndPush reports that the push has ended, so that later commands stop waiting for it.
// It does nothing for a command that is no push, and when it is called again.
func (p *StreamPosition) EndPush() {
	if p != nil && p.endPush != nil {
		p.endPush()
	}
}

// commandSigningPayload is the version-1 canonical form used when signing/verifying
// commands. Using map[string]string for Params avoids mutations from JSON-decoding
// proto string values, and UTC normalisation avoids timezone-dependent JSON output.
//
// Version 1 deliberately does NOT cover Command.Term (#3390): it had to stay
// byte-identical so stewards predating the term fence (#3436) kept verifying
// commands from a term-stamping controller. A v1-signed command's term is therefore
// transport-trusted only (authenticated by mTLS, not by the signature), so any party
// between signer and steward — an Outpost cache, an mTLS-terminating hop, a
// non-leader controller node — can rewrite it. Raising it defeats the fence and
// setting it to MaxUint64 wedges the steward's persisted high-water mark.
//
// Version 2 (commandSigningPayloadV2, #5174) closes that: it covers every v1 field,
// plus Term and an explicit payload-version field. The controller signs a
// command over v2 (#5285) unless the steward's current connection resolves to the
// floor profile, which it signs over v1 so a steward build that predates v2
// verifies it. The choice follows controller-held state for the connection
// (SignCommandVersion, SigningVersionSource), never a field of the command.
//
//   - Command.SigningPayloadVersion carries the version the signer used; the
//     steward verifies against the version the command names. Absent means v1 and
//     never selects v2.
//   - A steward refuses every stamped (Term > 0) command signed over v1, from first
//     start and before verifying its signature, so a downgrade to the unsigned-term
//     form cannot be forced.
//
// See docs/architecture/controller-operating-model.md — "Outbound Command Contract".
type commandSigningPayload struct {
	ID        string            `json:"id"`
	Type      CommandType       `json:"type"`
	StewardID string            `json:"steward_id,omitempty"`
	TenantID  string            `json:"tenant_id,omitempty"`
	Timestamp time.Time         `json:"timestamp"`
	Params    map[string]string `json:"params,omitempty"`
}

// commandSigningPayloadV2 is the version-2 canonical form: the v1 fields plus the
// payload version and the fencing term (#5174).
type commandSigningPayloadV2 struct {
	PayloadVersion uint32            `json:"payload_version"`
	ID             string            `json:"id"`
	Type           CommandType       `json:"type"`
	StewardID      string            `json:"steward_id,omitempty"`
	TenantID       string            `json:"tenant_id,omitempty"`
	Timestamp      time.Time         `json:"timestamp"`
	Params         map[string]string `json:"params,omitempty"`
	Term           uint64            `json:"term"`
}

// Command signing-payload versions (#5174).
const (
	// SigningPayloadV1 is the original payload; it does not cover Command.Term.
	SigningPayloadV1 uint32 = 1
	// SigningPayloadV2 covers Command.Term and carries its own version field.
	SigningPayloadV2 uint32 = 2
)

// ErrUnknownSigningPayloadVersion is returned for a version this build cannot
// compute signing bytes for.
var ErrUnknownSigningPayloadVersion = errors.New("unknown command signing payload version")

// InterfaceParamsToStringMap converts map[string]interface{} command params to the
// proto-wire-stable map[string]string form. String values are stored as-is; other
// values are JSON-encoded to strings. This is identical to what the gRPC transport
// does in interfaceMapToStringMap, so signing with this form matches the wire form.
func InterfaceParamsToStringMap(m map[string]interface{}) map[string]string {
	if len(m) == 0 {
		return nil
	}
	result := make(map[string]string, len(m))
	for k, v := range m {
		if s, ok := v.(string); ok {
			result[k] = s
		} else {
			data, err := json.Marshal(v)
			if err != nil {
				result[k] = fmt.Sprintf("%v", v)
			} else {
				result[k] = string(data)
			}
		}
	}
	return result
}

// CommandSigningBytes returns the version-1 canonical JSON bytes for signing or
// verifying a Command. It does not cover cmd.Term; use CommandSigningBytesVersion
// with SigningPayloadV2 for a term-covering payload. Signers should go through
// SignCommandForSteward, which picks the version per steward connection.
//
// rawParams must be the proto-wire string map of cmd.Params — either the map produced
// by the gRPC transport on receive (RawParams field of SignedCommand), or the result of
// InterfaceParamsToStringMap(cmd.Params) on the originating side. Using this canonical
// form ensures that both the signer (controller) and verifier (steward) produce identical
// bytes regardless of JSON-decode type coercions and timezone differences.
func CommandSigningBytes(cmd *Command, rawParams map[string]string) ([]byte, error) {
	return CommandSigningBytesVersion(cmd, rawParams, SigningPayloadV1)
}

// CommandSigningBytesVersion returns the canonical signing bytes for the named
// payload version. Any version other than v1 or v2 yields
// ErrUnknownSigningPayloadVersion; callers must resolve an absent version to v1
// explicitly (see CommandPayloadVersion).
func CommandSigningBytesVersion(cmd *Command, rawParams map[string]string, version uint32) ([]byte, error) {
	switch version {
	case SigningPayloadV1:
		return json.Marshal(commandSigningPayload{
			ID:        cmd.ID,
			Type:      cmd.Type,
			StewardID: cmd.StewardID,
			TenantID:  cmd.TenantID,
			Timestamp: cmd.Timestamp.UTC(),
			Params:    rawParams,
		})
	case SigningPayloadV2:
		return json.Marshal(commandSigningPayloadV2{
			PayloadVersion: SigningPayloadV2,
			ID:             cmd.ID,
			Type:           cmd.Type,
			StewardID:      cmd.StewardID,
			TenantID:       cmd.TenantID,
			Timestamp:      cmd.Timestamp.UTC(),
			Params:         rawParams,
			Term:           cmd.Term,
		})
	default:
		return nil, fmt.Errorf("%w: %d", ErrUnknownSigningPayloadVersion, version)
	}
}

// CommandPayloadVersion returns the signing-payload version a command names. An
// absent (zero) value is v1; it never selects a newer version.
func CommandPayloadVersion(cmd *Command) uint32 {
	if cmd.SigningPayloadVersion == 0 {
		return SigningPayloadV1
	}
	return cmd.SigningPayloadVersion
}

// FanOutResult reports per-steward delivery status from a FanOutCommand.
type FanOutResult struct {
	// Succeeded contains steward IDs that received the command
	Succeeded []string

	// Failed maps steward IDs to their delivery errors
	Failed map[string]error
}

// EventFilter defines criteria for filtering events during subscription.
type EventFilter struct {
	// StewardIDs filters events to specific stewards (empty = all)
	StewardIDs []string

	// TenantIDs filters events to specific tenants (empty = all)
	TenantIDs []string

	// EventTypes filters to specific event types (empty = all)
	EventTypes []EventType

	// MinSeverity filters events below this severity
	MinSeverity string
}

// Match checks if an event matches this filter.
func (f *EventFilter) Match(event *Event) bool {
	// Check steward ID filter
	if len(f.StewardIDs) > 0 {
		matched := false
		for _, id := range f.StewardIDs {
			if id == event.StewardID {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	// Check tenant ID filter
	if len(f.TenantIDs) > 0 {
		matched := false
		for _, id := range f.TenantIDs {
			if id == event.TenantID {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	// Check event type filter
	if len(f.EventTypes) > 0 {
		matched := false
		for _, typ := range f.EventTypes {
			if typ == event.Type {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}

	// Severity filtering could be added here if needed

	return true
}
