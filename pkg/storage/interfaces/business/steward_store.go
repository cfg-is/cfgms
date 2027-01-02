// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package business defines the StewardStore interface for durable fleet registry persistence.
package business

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ErrStewardNotFound is returned when a steward record does not exist.
var ErrStewardNotFound = errors.New("steward not found")

// ErrStewardAlreadyExists is returned when attempting to register an already-registered steward.
var ErrStewardAlreadyExists = errors.New("steward already exists")

// ErrIdentityKeyChanged is returned by RebindStewardIdentityIf when the stored
// IdentityKeyPub no longer equals the expected old key, i.e. another writer
// replaced the identity after the caller read it. Nothing is changed.
var ErrIdentityKeyChanged = errors.New("steward identity key changed")

// ErrStewardDeviceIDConflict is returned when a steward record cannot be written
// because a DIFFERENT steward in the same tenant already holds its device_id.
// It is distinct from ErrStewardAlreadyExists, which reports the same steward
// being registered twice and is benign for an idempotent retry. A device_id
// collision is not benign: two records sharing one device_id break
// GetStewardByDeviceID, the single lookup feeding the revocation gate, so a
// record still in "registered" state alongside a revoked sibling would let the
// revoked holder pass that gate. Providers enforce this with a unique index on
// (tenant_id, device_id) restricted to non-empty device_id, which is what makes
// the guard hold under concurrent claims rather than only in sequence (Issue #3403).
//
// A DEREGISTERED record does not hold its device_id (Issue #4534): decommissioning
// releases the device so the same machine can enroll again, while the record keeps
// the device_id for history matching. Revoked records still hold it. Device lookups
// return a non-deregistered record ahead of deregistered ones, so at most one live
// record answers for a device and an old deregistered record's key cannot be used
// to revive it once the device has re-enrolled.
var ErrStewardDeviceIDConflict = errors.New("device_id already registered by another steward in this tenant")

// ErrStewardRevoked is returned by callers of GetStewardByDeviceID when the
// returned record has Status == StewardStatusRevoked. The gate handler must
// check for revocation before verifying the proof-of-possession signature
// (revocation-before-PoP invariant, ADR-010 §3).
var ErrStewardRevoked = errors.New("steward revoked")

// StewardStatus represents the lifecycle state of a steward in the fleet.
// Records are never deleted; deregistered stewards are retained for audit.
type StewardStatus string

const (
	// StewardStatusRegistered indicates the steward has registered but not yet sent a heartbeat.
	StewardStatusRegistered StewardStatus = "registered"

	// StewardStatusActive indicates the steward is actively sending heartbeats.
	StewardStatusActive StewardStatus = "active"

	// StewardStatusLost indicates the steward has not been seen within the configured TTL.
	// The record is retained for audit; the steward may re-register.
	StewardStatusLost StewardStatus = "lost"

	// StewardStatusDeregistered indicates the steward has been explicitly deregistered.
	// Records are retained for audit history.
	StewardStatusDeregistered StewardStatus = "deregistered"

	// StewardStatusArchived indicates the steward's mTLS cert has expired and the
	// steward is offline. The steward may re-enter the fleet via the registration-refresh
	// flow (ADR-010). A pending_refresh_requests entry is created when a refresh challenge
	// is received for an archived steward.
	StewardStatusArchived StewardStatus = "archived"

	// StewardStatusDormant indicates the steward has been archived for longer than
	// RefreshPolicy.MaxDormancyDays. Refresh requests are auto-rejected unless an
	// operator overrides the policy. MaxDormancyDays == nil means the dormancy backstop
	// is disabled (default OFF, ADR-010 §4).
	StewardStatusDormant StewardStatus = "dormant"

	// StewardStatusRevoked indicates the steward has been permanently denied re-entry.
	// GetStewardByDeviceID returns the record regardless; callers must check the status
	// and return ErrStewardRevoked before performing any proof-of-possession verification
	// (revocation-before-PoP ordering invariant, ADR-010 §3).
	StewardStatusRevoked StewardStatus = "revoked"

	// StewardStatusTampered indicates the steward raised a tamper alarm (a heartbeat
	// carrying a tamper reason code) about its own host. Lifecycle: set only by a
	// tamper alarm from registered, active, lost or archived; ended only by an
	// operator restore or ban. Heartbeat recovery and reconnection must not clear
	// it. Unlike a quarantined steward it is never hidden from default lists.
	StewardStatusTampered StewardStatus = "tampered"
)

// MayConnect reports whether a steward whose record has this status may connect to the
// controller, reconnect and make calls. It is the one list of these states. A status
// that only the registration-refresh flow (ADR-010 §3/§4) ends is not in it. The locked
// state is, because such a steward must keep reporting; what it may receive is a separate
// decision.
func (s StewardStatus) MayConnect() bool { return slices.Contains(MayConnectStatuses(), s) }

// MayConnectStatuses returns the states for which MayConnect is true.
func MayConnectStatuses() []StewardStatus {
	return []StewardStatus{StewardStatusRegistered, StewardStatusActive, StewardStatusLost, StewardStatusTampered}
}

// StewardRecord holds the durable fleet registration data for a single steward.
// Fields that are only meaningful during the current process lifetime (task latency
// counters, recovery attempt counters) belong in HealthMetrics, not here.
type StewardRecord struct {
	// ID is the unique steward identifier, assigned at registration.
	ID string `json:"id"`

	// TenantID is the tenant this steward belongs to, derived from the registration token
	// used during HTTP registration. Set at first registration; authoritative source is
	// RegistrationToken.TenantID from the RegistrationTokenStore.
	TenantID string `json:"tenant_id"`

	// Hostname is the DNS hostname of the steward's machine.
	Hostname string `json:"hostname"`

	// Platform is the operating system (e.g. "linux", "windows", "darwin").
	Platform string `json:"platform"`

	// Arch is the CPU architecture (e.g. "amd64", "arm64").
	Arch string `json:"arch"`

	// Version is the steward binary version at last registration.
	Version string `json:"version"`

	// IPAddress is the IP address of the steward at last contact.
	IPAddress string `json:"ip_address"`

	// Status is the current lifecycle state of the steward.
	Status StewardStatus `json:"status"`

	// Hidden is the operator-controlled fleet-view visibility flag (Issue #2944).
	// Orthogonal to Status: hiding a steward does not change its lifecycle state.
	Hidden bool `json:"hidden"`

	// RegisteredAt is the time the steward first registered.
	RegisteredAt time.Time `json:"registered_at"`

	// LastSeen is the time of any steward activity (registration, heartbeat, or other RPC).
	LastSeen time.Time `json:"last_seen"`

	// LastHeartbeatAt is the time of the last heartbeat or authenticated connect that a
	// controller node recorded (UpdateHeartbeat). A connect of a tampered steward is
	// recorded only while no time is held.
	// Distinct from LastSeen: a steward may be visible (last_seen recent) without sending heartbeats.
	LastHeartbeatAt time.Time `json:"last_heartbeat_at"`

	// DeviceID is the 64-character lowercase hex fingerprint of the steward's Ed25519
	// identity key. Set by S2c (populate-identity-fields story). Empty for stewards
	// registered before ADR-010 was implemented.
	DeviceID string `json:"device_id"`

	// IdentityKeyPub is the raw 32-byte Ed25519 public key for this steward's device
	// identity. Separate from the rotating mTLS certificate (ADR-010 §1). Set by S2c.
	IdentityKeyPub []byte `json:"identity_key_pub"`

	// KeyProtectionLevel describes how the private key material is protected on the
	// steward host: "file" (software-only) or "tpm" (hardware-backed). Set by S2c.
	KeyProtectionLevel string `json:"key_protection_level"`

	// KeyAlgorithm is the device key algorithm: "ed25519" or "ecdsa-p256" (ADR-011
	// Amendment 3). Empty means "ed25519": records written before the field existed
	// read back as ed25519. For ed25519 IdentityKeyPub is the raw 32-byte key; for
	// ecdsa-p256 it is the PKIX (SubjectPublicKeyInfo) DER encoding.
	KeyAlgorithm string `json:"key_algorithm,omitempty"`

	// LastProvenanceJSON is the last observed provenance snapshot serialised as JSON.
	// Provenance is a set of device-identity signals (hostname, MAC, CPU serial, etc.)
	// used by the gate handler (S3b) to score re-entry confidence. Updated at each
	// successful refresh. Empty until the first refresh cycle completes.
	LastProvenanceJSON string `json:"last_provenance_json"`

	// HealthReasons is the current set of machine-readable reasons the steward
	// last reported for a non-healthy status. Only the current set is kept; it is
	// replaced by SetHealthReasons and empty when the steward is healthy. Records
	// written before the field existed read back with no reasons.
	HealthReasons []HealthReasonRecord `json:"health_reasons,omitempty"`

	// LauncherVersion and LauncherSHA256 identify the launcher that supervised
	// the steward when it last reported one in a heartbeat: the launcher's build
	// version (empty under launchers that predate reporting it) and the lowercase
	// hex SHA-256 of its binary. Written only by SetLauncherIdentity. Both are
	// empty for a steward that never reported a launcher and for records written
	// before the fields existed.
	LauncherVersion string `json:"launcher_version,omitempty"`
	LauncherSHA256  string `json:"launcher_sha256,omitempty"`

	// LauncherChangeState and LauncherChangeVersion are the state ("pending",
	// "committed" or "rolled_back") and target version of the most recent
	// launcher change the steward reported. Written only by SetLauncherIdentity.
	// Both are empty when no change was reported and for records written before
	// the fields existed.
	LauncherChangeState   string `json:"launcher_change_state,omitempty"`
	LauncherChangeVersion string `json:"launcher_change_version,omitempty"`

	// LauncherDeclaredVersion, LauncherPlacementState and LauncherPlacementError
	// are the launcher version declared in the last config the steward applied
	// and whether placing it failed ("none", "ok" or "failed", with the reason
	// only for "failed"), as the steward last reported them. Written only by SetLauncherIdentity. All
	// three are empty when none was reported and for records written before the
	// fields existed.
	LauncherDeclaredVersion string `json:"launcher_declared_version,omitempty"`
	LauncherPlacementState  string `json:"launcher_placement_state,omitempty"`
	LauncherPlacementError  string `json:"launcher_placement_error,omitempty"`

	// Capabilities is the steward's durable capability record, keyed to the
	// connection that wrote it. It is nil (absent) for records written before the
	// field existed and for stewards that have never connected since. Written only
	// by ResetCapabilities and DeclareCapabilities.
	Capabilities *StewardCapabilityRecord `json:"capabilities,omitempty"`

	// LastRun is the result of the latest configuration run the steward
	// reported, or nil when none was recorded. Written only by RecordRun.
	LastRun *StewardRunResult `json:"last_run,omitempty"`

	// Removal is the requested removal of the agent, or nil when none was
	// requested. After registration it is written only by CompareAndSetRemoval,
	// UpdateStewardTenant and the two rebind methods.
	Removal *StewardRemoval `json:"removal,omitempty"`
}

// NeverConnected reports whether the steward registered and has had no connection recorded
// since: the record is registered and holds no LastHeartbeatAt. The first
// connection writes LastHeartbeatAt, and a re-admitted steward keeps it. False for a nil
// record.
func (r *StewardRecord) NeverConnected() bool {
	return r != nil && r.Status == StewardStatusRegistered && r.LastHeartbeatAt.IsZero()
}

// StatusOrRegistered returns the status to store for a new record: Status, or registered
// when it is empty.
func (r *StewardRecord) StatusOrRegistered() StewardStatus {
	if r.Status == "" {
		return StewardStatusRegistered
	}
	return r.Status
}

// ConnectionFailure returns the reported connection failure of a steward that has never
// connected (NeverConnected). ok is false when there is none.
func (r *StewardRecord) ConnectionFailure() (failure HealthReasonRecord, ok bool) {
	if !r.NeverConnected() {
		return HealthReasonRecord{}, false
	}
	for _, reason := range r.HealthReasons {
		if !reason.At.IsZero() {
			return reason, true
		}
	}
	return HealthReasonRecord{}, false
}

// ShownHealthReasons returns the reasons to show for the record: HealthReasons, without a
// connection failure once the steward is no longer NeverConnected. Such a failure stays
// stored until the steward's next heartbeat replaces the set.
func (r *StewardRecord) ShownHealthReasons() []HealthReasonRecord {
	if r == nil {
		return nil
	}
	if r.NeverConnected() {
		return r.HealthReasons
	}
	var out []HealthReasonRecord
	for _, reason := range r.HealthReasons {
		if reason.At.IsZero() {
			out = append(out, reason)
		}
	}
	return out
}

// LauncherReport is the launcher report SetLauncherIdentity writes onto a
// steward record. Each field is stored in the StewardRecord field of the same
// name.
type LauncherReport struct {
	LauncherVersion string
	LauncherSHA256  string

	LauncherChangeState   string
	LauncherChangeVersion string

	LauncherDeclaredVersion string
	LauncherPlacementState  string
	LauncherPlacementError  string
}

// LauncherReportOf returns the launcher report stored on rec.
func LauncherReportOf(rec *StewardRecord) LauncherReport {
	return LauncherReport{
		LauncherVersion:         rec.LauncherVersion,
		LauncherSHA256:          rec.LauncherSHA256,
		LauncherChangeState:     rec.LauncherChangeState,
		LauncherChangeVersion:   rec.LauncherChangeVersion,
		LauncherDeclaredVersion: rec.LauncherDeclaredVersion,
		LauncherPlacementState:  rec.LauncherPlacementState,
		LauncherPlacementError:  rec.LauncherPlacementError,
	}
}

// Capability record states.
const (
	// StewardCapabilityPending means a connection was opened and the steward has
	// not declared its capabilities on it yet.
	StewardCapabilityPending = "pending"
	// StewardCapabilityDeclared means the steward declared its capability sets.
	StewardCapabilityDeclared = "declared"
	// StewardCapabilityFloor means the record holds the baseline (floor) sets
	// rather than a steward declaration.
	StewardCapabilityFloor = "floor"
)

// StewardCapabilityRecord is the durable capability record of a steward. It is
// shared durable state (not per-process) so any controller node reads the same
// record. Writes are keyed to ConnectionID so a late write from an old stream
// cannot overwrite a newer connection's record. It deliberately carries plain
// integers rather than control-plane types so the storage interfaces stay free
// of transport imports.
type StewardCapabilityRecord struct {
	// State is one of StewardCapabilityPending, StewardCapabilityDeclared or
	// StewardCapabilityFloor.
	State string `json:"state"`

	// ConnectionID identifies the connection this record belongs to.
	ConnectionID string `json:"connection_id"`

	// ConnectedAt is when ResetCapabilities opened this connection's record.
	ConnectedAt time.Time `json:"connected_at"`

	// CommandTypes is the declared set of command type numbers.
	CommandTypes []int32 `json:"command_types,omitempty"`

	// SigningPayloadVersions is the declared set of signing payload versions.
	SigningPayloadVersions []uint32 `json:"signing_payload_versions,omitempty"`

	// Features is the declared set of feature names. It is additive: a record
	// written before the field existed reads as declaring none, and an older
	// reader ignores it.
	Features []string `json:"features,omitempty"`

	// UpdatedAt is when the record was last written.
	UpdatedAt time.Time `json:"updated_at"`
}

// ValidStewardCapabilityState reports whether state is one of the defined
// capability record states.
func ValidStewardCapabilityState(state string) bool {
	switch state {
	case StewardCapabilityPending, StewardCapabilityDeclared, StewardCapabilityFloor:
		return true
	}
	return false
}

// Clone returns a deep copy of the record, or nil for a nil receiver.
func (c *StewardCapabilityRecord) Clone() *StewardCapabilityRecord {
	if c == nil {
		return nil
	}
	out := *c
	out.CommandTypes = append([]int32(nil), c.CommandTypes...)
	out.SigningPayloadVersions = append([]uint32(nil), c.SigningPayloadVersions...)
	out.Features = append([]string(nil), c.Features...)
	return &out
}

// EncodeStewardCapabilities serialises a capability record as JSON for the SQL
// providers; a nil record is stored as "" (absent).
func EncodeStewardCapabilities(c *StewardCapabilityRecord) (string, error) {
	if c == nil {
		return "", nil
	}
	b, err := json.Marshal(c)
	if err != nil {
		return "", fmt.Errorf("failed to encode steward capabilities: %w", err)
	}
	return string(b), nil
}

// DecodeStewardCapabilities parses the stored JSON. "" (a record written before
// the column existed) and malformed data read as absent (nil).
func DecodeStewardCapabilities(s string) *StewardCapabilityRecord {
	if s == "" {
		return nil
	}
	var c StewardCapabilityRecord
	if err := json.Unmarshal([]byte(s), &c); err != nil || !ValidStewardCapabilityState(c.State) {
		return nil
	}
	return &c
}

// NewDeclaredStewardCapabilities builds the record DeclareCapabilities stores:
// the argument's sets and state (empty state means declared) bound to
// connectionID, keeping the connect time of the existing record and stamping
// UpdatedAt with now. It returns an error for an undefined state.
func NewDeclaredStewardCapabilities(existing *StewardCapabilityRecord, connectionID string, c StewardCapabilityRecord, now time.Time) (*StewardCapabilityRecord, error) {
	if connectionID == "" {
		return nil, fmt.Errorf("connection ID cannot be empty")
	}
	if c.State == "" {
		c.State = StewardCapabilityDeclared
	}
	if !ValidStewardCapabilityState(c.State) {
		return nil, fmt.Errorf("invalid capability state %q", c.State)
	}
	out := c.Clone()
	out.ConnectionID = connectionID
	out.UpdatedAt = now
	if existing != nil {
		out.ConnectedAt = existing.ConnectedAt
	}
	return out, nil
}

// ApplyStewardCapabilityDeclaration is the compare-and-set step of
// DeclareCapabilities for the providers that store the record as JSON. It
// validates the arguments, then reports applied=true with the encoded record to
// store only when existingJSON still belongs to connectionID; otherwise it
// reports applied=false and the stored record must stay unchanged.
func ApplyStewardCapabilityDeclaration(existingJSON, connectionID string, c StewardCapabilityRecord, now time.Time) (encoded string, applied bool, err error) {
	existing := DecodeStewardCapabilities(existingJSON)
	rec, err := NewDeclaredStewardCapabilities(existing, connectionID, c, now)
	if err != nil {
		return "", false, err
	}
	if existing == nil || existing.ConnectionID != connectionID {
		return "", false, nil
	}
	encoded, err = EncodeStewardCapabilities(rec)
	if err != nil {
		return "", false, err
	}
	return encoded, true, nil
}

// NewPendingStewardCapabilities builds the record ResetCapabilities stores: state
// pending, bound to connectionID, connected and updated at now, no declared sets.
func NewPendingStewardCapabilities(connectionID string, now time.Time) (*StewardCapabilityRecord, error) {
	if connectionID == "" {
		return nil, fmt.Errorf("connection ID cannot be empty")
	}
	return &StewardCapabilityRecord{
		State:        StewardCapabilityPending,
		ConnectionID: connectionID,
		ConnectedAt:  now,
		UpdatedAt:    now,
	}, nil
}

// Run statuses that mean a configuration run did not complete.
const (
	stewardRunStatusError          = "ERROR"
	stewardRunStatusRetryExhausted = "RETRY_EXHAUSTED"
)

// StewardResourceNotApplied names one resource a configuration run did not
// apply. Resource is empty for a required module that no resource uses, and
// Module too for a run that failed as a whole. Values originate from the steward
// and are bounded by the controller before they reach the store.
type StewardResourceNotApplied struct {
	Resource string `json:"resource"`
	Module   string `json:"module"`
	Reason   string `json:"reason,omitempty"`
}

// StewardRunResult is the result of one configuration run of a steward.
type StewardRunResult struct {
	// ReportedAt is the time the steward gave its report, by its own clock: it
	// orders the reports of one steward and is not comparable to controller time.
	ReportedAt time.Time `json:"reported_at"`
	// ReceivedAt is the time the controller received the report.
	ReceivedAt    time.Time `json:"received_at"`
	ConfigVersion string    `json:"config_version,omitempty"`
	Status        string    `json:"status"`
	// NotApplied lists the resources the run did not apply, and NotAppliedOmitted
	// counts those left out of the list: beyond its size limit, or all of them when
	// the steward's tenant may not read them (NextStewardRun).
	NotApplied        []StewardResourceNotApplied `json:"not_applied,omitempty"`
	NotAppliedOmitted int                         `json:"not_applied_omitted,omitempty"`
	// TenantID is the steward's tenant when RecordRun stored the result; only that
	// tenant reads the details (ForTenant).
	TenantID string `json:"tenant_id,omitempty"`
	// ConfigID is the identifier (StewardConfigID) of the configuration the run
	// applied, as the steward reports it. RecordRun reads it and does not store it.
	ConfigID string `json:"-"`
}

// StewardConfigID identifies a configuration tenantID delivers, by the tenant and
// by contentDigest. The steward returns it with the report of a run, which so tells
// whose configuration the run applied.
func StewardConfigID(tenantID, contentDigest string) string {
	return fmt.Sprintf("%x.%s", sha256.Sum256([]byte(tenantID)), contentDigest)
}

// ofTenant reports whether the run applied a configuration that tenantID delivered.
// It is false when the report does not say whose configuration that was: a steward or
// a controller of an earlier version gives no identifier that names a tenant.
func (r *StewardRunResult) ofTenant(tenantID string) bool {
	_, digest, ok := strings.Cut(r.ConfigID, ".")
	return ok && tenantID != "" && r.ConfigID == StewardConfigID(tenantID, digest)
}

// Incomplete reports whether the run left the configuration not fully applied.
// A nil receiver (no run recorded) is not incomplete.
func (r *StewardRunResult) Incomplete() bool {
	if r == nil {
		return false
	}
	return r.Status == stewardRunStatusError || r.Status == stewardRunStatusRetryExhausted ||
		len(r.NotApplied) > 0 || r.NotAppliedOmitted > 0
}

// WithoutDetails returns the result without what the configuration contained:
// whether the run was incomplete stays, and the resources are counted as omitted.
func (r *StewardRunResult) WithoutDetails() *StewardRunResult {
	if r == nil {
		return nil
	}
	return &StewardRunResult{
		ReportedAt:        r.ReportedAt,
		ReceivedAt:        r.ReceivedAt,
		Status:            r.Status,
		NotAppliedOmitted: len(r.NotApplied) + r.NotAppliedOmitted,
	}
}

// ForTenant returns the result as tenantID, the steward's tenant, reads it: without
// details when it was stored under another one. UpdateStewardTenant has removed them
// already, except in a move made by a controller version that does not know this
// result, which can run beside this one during an upgrade.
func (r *StewardRunResult) ForTenant(tenantID string) *StewardRunResult {
	if r == nil || r.TenantID == tenantID {
		return r
	}
	return r.WithoutDetails()
}

// Clone returns a deep copy of the result, or nil for a nil receiver.
func (r *StewardRunResult) Clone() *StewardRunResult {
	if r == nil {
		return nil
	}
	out := *r
	out.NotApplied = append([]StewardResourceNotApplied(nil), r.NotApplied...)
	return &out
}

// stewardRunOrderPeriod is how long a stored run result is protected from a
// report with an earlier time.
const stewardRunOrderPeriod = 10 * time.Minute

// StewardRunSupersedes reports whether run replaces the stored result existing.
//
// A steward delivers queued reports after a reconnect, possibly behind a newer
// one, and the controller handles events in parallel, so a report with an
// earlier ReportedAt does not replace a result received less than 10 minutes
// before it. After that period the report counts, because an earlier time then
// most likely means that the steward's clock went back.
func StewardRunSupersedes(existing *StewardRunResult, run StewardRunResult) bool {
	return existing == nil || !run.ReportedAt.Before(existing.ReportedAt) ||
		run.ReceivedAt.Sub(existing.ReceivedAt) >= stewardRunOrderPeriod
}

// NextStewardRun returns the result to store for a steward of tenantID that
// reported run, or nil when existing must stay (StewardRunSupersedes).
//
// A tenant reads only what its own configuration contained, so the result keeps its
// details only when the run applied a configuration of tenantID. After a move a
// steward still reports runs of the configuration it held before.
func NextStewardRun(existing *StewardRunResult, tenantID string, run StewardRunResult) *StewardRunResult {
	if !StewardRunSupersedes(existing, run) {
		return nil
	}
	next := run.Clone()
	if !run.ofTenant(tenantID) {
		next = next.WithoutDetails()
	}
	next.TenantID, next.ConfigID = tenantID, ""
	return next
}

// ApplyStewardRun is NextStewardRun for the providers that store the result as
// JSON: applied=false means the stored value must stay unchanged.
func ApplyStewardRun(existingJSON, tenantID string, run StewardRunResult) (encoded string, applied bool, err error) {
	next := NextStewardRun(DecodeStewardRun(existingJSON, tenantID), tenantID, run)
	if next == nil {
		return "", false, nil
	}
	encoded, err = EncodeStewardRun(next)
	if err != nil {
		return "", false, err
	}
	return encoded, true, nil
}

// MovedStewardRun is the stored value of existingJSON after the steward moved to
// another tenant (StewardRunResult.WithoutDetails).
func MovedStewardRun(existingJSON string) (string, error) {
	return EncodeStewardRun(DecodeStewardRun(existingJSON, "").WithoutDetails())
}

// EncodeStewardRun serialises a run result as JSON for the SQL providers; a nil
// result is stored as "" (absent).
func EncodeStewardRun(r *StewardRunResult) (string, error) {
	if r == nil {
		return "", nil
	}
	// Without HTML escaping the stored size stays close to the size limits of the
	// values, which a steward could otherwise multiply.
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return "", fmt.Errorf("failed to encode steward run result: %w", err)
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

// DecodeStewardRun parses the stored JSON of a steward of tenantID (ForTenant); "" is
// absent (nil). A value that
// cannot be read is an incomplete run without details, so that the steward does
// not read as compliant, and its zero times let the next report replace it.
func DecodeStewardRun(s, tenantID string) *StewardRunResult {
	if s == "" {
		return nil
	}
	var r StewardRunResult
	if err := json.Unmarshal([]byte(s), &r); err != nil || r.Status == "" {
		return &StewardRunResult{Status: stewardRunStatusError}
	}
	return r.ForTenant(tenantID)
}

// HealthReasonRecord is one persisted health reason. Values originate from the
// steward and are bounded by the controller before they reach the store.
type HealthReasonRecord struct {
	Component string `json:"component"`
	Code      string `json:"code"`
	Message   string `json:"message,omitempty"`
	// At is the time the controller received the report. It is set only for a
	// connection failure (RecordConnectionFailure).
	At time.Time `json:"at,omitzero"`
}

// StewardFilter defines criteria for filtering steward queries.
type StewardFilter struct {
	// Status filters records to the given lifecycle state. Empty means no filter.
	Status StewardStatus `json:"status,omitempty"`
}

// StewardStore defines the storage interface for durable fleet registry data.
//
// The controller uses this interface to persist steward registrations so that the
// fleet view (last-seen, heartbeat, status, platform) survives controller restarts
// without waiting for all stewards to re-register.
//
// Ephemeral per-process metrics (task latency, config errors, recovery counters)
// belong in HealthMetrics and must NOT be stored here.
type StewardStore interface {
	// RegisterSteward creates a new steward record. The store sets RegisteredAt and
	// LastSeen to the current time, whatever the record holds. Returns
	// ErrStewardAlreadyExists if a record with the same ID already exists.
	RegisterSteward(ctx context.Context, record *StewardRecord) error

	// ImportSteward writes a steward record copied from another store: RegisteredAt,
	// LastSeen and LastHeartbeatAt are stored as the record holds them, to the precision
	// of the store. When a record with the same ID exists, only its Status and these
	// three times are replaced, and a record without a heartbeat time leaves the stored
	// one. An empty Status is stored as registered. Returns ErrStewardDeviceIDConflict
	// for a new record when RegisterSteward would. It is for storage migration; a steward
	// that registers goes through RegisterSteward.
	ImportSteward(ctx context.Context, record *StewardRecord) error

	// UpdateHeartbeat records a heartbeat for the given steward, updating both
	// last_heartbeat_at and last_seen to the current time. A non-empty version
	// replaces the stored Version; an empty version leaves it unchanged. A record
	// that is lost becomes active in the same write; every other status is kept.
	// Returns ErrStewardNotFound if no record exists for the ID.
	UpdateHeartbeat(ctx context.Context, stewardID, version string) error

	// GetSteward retrieves the record for the given steward ID.
	// Returns ErrStewardNotFound if no record exists.
	GetSteward(ctx context.Context, stewardID string) (*StewardRecord, error)

	// GetStewardByDeviceID retrieves the record whose DeviceID matches the given
	// 64-character hex fingerprint, with NO tenant predicate. Device identifiers
	// are allowed to collide across tenants by design (only same-tenant device_id
	// is unique, enforced by ErrStewardDeviceIDConflict), so when more than one
	// record shares deviceID this returns a single, deterministic record — the
	// match with the lexicographically smallest ID — never an arbitrary one.
	//
	// This is the unscoped form. A caller holding an authenticated tenant MUST
	// use GetStewardByDeviceIDForTenant instead; this form exists ONLY for the
	// pre-authentication registration-refresh handshake (handleRefreshChallenge /
	// handleRefreshComplete in handlers_registration_refresh.go), where the tenant
	// is not yet known — it arrives, if at all, as an unauthenticated, caller-
	// asserted request field and MUST NOT be used to scope this lookup. On that
	// path the returned record's identity is instead confirmed by proof-of-
	// possession: the caller must sign the challenge nonce with the private key
	// matching the returned record's IdentityKeyPub, so a device-id collision
	// cannot be used to act on another tenant's record even though the lookup
	// itself is unscoped (Issue #4350).
	//
	// Returns ErrStewardNotFound when no matching record exists. Callers must
	// inspect the returned record's Status field and return ErrStewardRevoked if
	// Status == StewardStatusRevoked — the store does not surface the revocation
	// error directly (ADR-010 §3 revocation-before-PoP ordering invariant).
	GetStewardByDeviceID(ctx context.Context, deviceID string) (*StewardRecord, error)

	// GetStewardByDeviceIDForTenant retrieves the record whose DeviceID matches
	// the given fingerprint AND whose TenantID matches tenantID. This is the
	// tenant-scoped form: use it whenever the caller holds an authenticated
	// tenant (e.g. from a registration token, an authorized admin principal, or
	// an already-tenant-checked pending-* record) so a device_id collision with a
	// different tenant can never be returned. Returns ErrStewardNotFound when no
	// matching record exists in the given tenant, even if deviceID matches a
	// record belonging to a different tenant.
	GetStewardByDeviceIDForTenant(ctx context.Context, deviceID, tenantID string) (*StewardRecord, error)

	// ListStewards returns all steward records regardless of status.
	ListStewards(ctx context.Context) ([]*StewardRecord, error)

	// ListStewardsByStatus returns steward records with the given status.
	// Uses an indexed query on the SQLite backend for efficiency.
	ListStewardsByStatus(ctx context.Context, status StewardStatus) ([]*StewardRecord, error)

	// UpdateStewardStatus updates the lifecycle status of the given steward.
	// Returns ErrStewardNotFound if no record exists.
	UpdateStewardStatus(ctx context.Context, stewardID string, status StewardStatus) error

	// TransitionStewardStatus moves the steward to status only if its stored
	// status is one of from, evaluated atomically with the write. It returns
	// true when the write was applied and false (with a nil error) when the
	// current status is not in from, so a system-initiated transition (heartbeat
	// promotion, lost-marking) can never overwrite a status an operator set
	// concurrently, such as revoked. A read-then-UpdateStewardStatus sequence is
	// NOT equivalent: the status can change between the read and the write.
	// Returns ErrStewardNotFound if no record exists.
	TransitionStewardStatus(ctx context.Context, stewardID string, status StewardStatus, from ...StewardStatus) (bool, error)

	// SetStewardHidden sets the operator-controlled visibility flag for the given steward.
	// Returns ErrStewardNotFound if no record exists.
	SetStewardHidden(ctx context.Context, stewardID string, hidden bool) error

	// SetHealthReasons replaces the steward's current health reason set (nil or
	// empty clears it). It touches only that field, so the heartbeat path never
	// rewrites the whole record. Returns ErrStewardNotFound if no record exists.
	SetHealthReasons(ctx context.Context, stewardID string, reasons []HealthReasonRecord) error

	// RecordConnectionFailure replaces the steward's health reason set with reason,
	// only while the stored status is registered and no last heartbeat is recorded,
	// evaluated atomically with the write. It returns true when the write was applied
	// and false (with a nil error) when the record is not in that state. It touches no
	// other field. Returns ErrStewardNotFound if no record exists.
	RecordConnectionFailure(ctx context.Context, stewardID string, reason HealthReasonRecord) (bool, error)

	// SetLauncherIdentity replaces the launcher report on the steward's record
	// with r (any value may be empty): the launcher version and hash, the state
	// and target version of its most recent launcher change, and the declared
	// launcher version with its placement state and error. It touches only
	// those fields and not the heartbeat timestamps. Returns ErrStewardNotFound
	// if no record exists.
	SetLauncherIdentity(ctx context.Context, stewardID string, r LauncherReport) error

	// ResetCapabilities starts a new connection's capability record: state
	// pending, the given connection ID, connect time now, no declared sets. It
	// replaces any earlier record, so a newer connection always supersedes an
	// older one. connectionID must be non-empty. It touches only that field.
	// Returns ErrStewardNotFound if no record exists.
	ResetCapabilities(ctx context.Context, stewardID, connectionID string) error

	// DeclareCapabilities stores c as the steward's capability record, as a
	// compare-and-set on the connection: it applies only when the stored
	// Capabilities.ConnectionID equals connectionID, evaluated atomically with
	// the write. Otherwise (a newer connection has reset the record, or none was
	// ever reset) it returns applied=false with a nil error and the record is
	// unchanged, so a late write from an old stream cannot overwrite a newer
	// connection. The stored record takes its sets and State from c (empty State
	// means declared), its ConnectionID from the argument, keeps the connect time
	// set by ResetCapabilities and stamps UpdatedAt. An undefined State or an
	// empty connectionID is an error. Returns ErrStewardNotFound if no record
	// exists. Read the result through GetSteward.
	DeclareCapabilities(ctx context.Context, stewardID, connectionID string, c StewardCapabilityRecord) (applied bool, err error)

	// CompareAndSetRemoval stores next as the steward's Removal only when the
	// stored revision is expectRevision (0 when none is stored), evaluated
	// atomically with the write. The stored removal has revision
	// expectRevision+1 and the steward's tenant; next.Revision is ignored, and a
	// next.TenantID that is set and is not the steward's is not applied. It touches
	// only that field. It returns the stored removal with applied=true, or the
	// present one (nil when none) with applied=false and a nil error. An invalid
	// next (StewardRemoval.Validate) is an error and nothing is written. Returns
	// ErrStewardNotFound if no record exists.
	CompareAndSetRemoval(ctx context.Context, stewardID string, expectRevision int64, next StewardRemoval) (stored *StewardRemoval, applied bool, err error)

	// RecordRun replaces the steward's LastRun with run, evaluated atomically
	// with the write. It touches only that field (not last_seen). It returns
	// applied=false with a nil error, leaving the record unchanged, when
	// StewardRunSupersedes refuses run as older than the stored result. It
	// stores the details of run only when run.ConfigID names a configuration of the
	// steward's tenant (NextStewardRun). Returns
	// ErrStewardNotFound if no record exists.
	RecordRun(ctx context.Context, stewardID string, run StewardRunResult) (applied bool, err error)

	// SetStewardProvenance replaces the steward's recorded provenance baseline
	// (LastProvenanceJSON) with provenanceJSON (ADR-034 §2). It is written at
	// first admission (trust on first use) and when an operator approves a
	// refresh; a connection that scores below the match threshold must never
	// call it. Returns ErrStewardNotFound if no record exists.
	SetStewardProvenance(ctx context.Context, stewardID, provenanceJSON string) error

	// RebindStewardIdentity points the steward record at a different machine's
	// device identity (ADR-034 §5 "move"): DeviceID, IdentityKeyPub and
	// KeyProtectionLevel and KeyAlgorithm (empty = ed25519) are replaced and LastProvenanceJSON is cleared so the
	// new machine re-baselines at its next admission. The unique (tenant_id,
	// device_id) rule applies: when another non-deregistered steward in the same
	// tenant already holds deviceID the call returns ErrStewardDeviceIDConflict
	// and changes nothing. Returns ErrStewardNotFound if no record exists.
	// Only the operator move-identity endpoint may call it; the repair path
	// calls the compare-and-swap sibling RebindStewardIdentityIf instead. The
	// same write ends an open or failed Removal as cancelled and drops a finished
	// one (StewardRemoval.Rebound).
	RebindStewardIdentity(ctx context.Context, stewardID, deviceID string, identityKeyPub []byte, keyProtectionLevel, keyAlgorithm string) error

	// RebindStewardIdentityIf performs the same field replacement and clears the
	// same state as RebindStewardIdentity, but only if the stored IdentityKeyPub
	// still equals expectedOldKey at the instant it is applied (atomically).
	// Otherwise it returns ErrIdentityKeyChanged and changes nothing, so two
	// parallel completions authorized against the same key cannot both win.
	// Returns ErrStewardNotFound if no record exists and
	// ErrStewardDeviceIDConflict under the same rule as RebindStewardIdentity.
	// Called by the identity repair path.
	RebindStewardIdentityIf(ctx context.Context, stewardID string, expectedOldKey []byte, deviceID string, identityKeyPub []byte, keyProtectionLevel, keyAlgorithm string) error

	// UpdateStewardTenant moves a steward to a different tenant, guarded by a
	// compare-and-swap on the steward's current tenant (Issue #3895): the write
	// only applies if the record's tenant_id still equals expectedTenantID at
	// the instant it is applied. Returns ErrStewardNotFound if no record exists
	// for stewardID, OR if a concurrent writer already moved it away from
	// expectedTenantID — both report the same sentinel, mirroring the
	// PendingRegistrationStore guard pattern in pending_registration_store.go.
	// Callers that already resolved existence via their own GetSteward should
	// treat a post-existence-check ErrStewardNotFound as a lost race, not a
	// fresh not-found.
	UpdateStewardTenant(ctx context.Context, stewardID, expectedTenantID, newTenantID string) error

	// DeregisterSteward marks the steward as deregistered. Records are retained
	// for audit history; use ListStewardsByStatus to exclude them from active views.
	// Returns ErrStewardNotFound if no record exists.
	DeregisterSteward(ctx context.Context, stewardID string) error

	// GetStewardsSeen returns all stewards whose last_seen time is after the given time.
	GetStewardsSeen(ctx context.Context, since time.Time) ([]*StewardRecord, error)

	// HealthCheck verifies the store is reachable and operational.
	HealthCheck(ctx context.Context) error

	// Initialize prepares the store (creates directories, tables, etc.).
	// Safe to call multiple times.
	Initialize(ctx context.Context) error

	// Close releases any resources held by the store.
	Close() error
}
