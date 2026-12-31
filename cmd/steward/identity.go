// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package main

import (
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/cfgis/cfgms/pkg/atomicfile"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/registration/identity"
)

// identityFileName is the name of the on-disk steward identity file,
// stored alongside the cert store in defaultCertStoreDir().
// pendingStateFileName is the name of the on-disk pending registration state file.
// Stored alongside the identity file in defaultCertStoreDir() so restarts resume
// the same pending record rather than creating a new one on each restart (Issue #1899).
const pendingStateFileName = "steward-pending.json"

// PendingState holds the pending registration ID issued by the controller when
// registration.workflow is set to "manual". Persisted between restarts so the
// steward resumes polling the same record instead of creating duplicate entries.
//
// ClientKeyPEM is the PKCS8 PEM-encoded private key the steward generated
// locally for this pending registration's CSR (Issue #3780 follow-up). Without
// it, a restart during the quarantine poll window resumes polling with a fresh
// HTTPClient that never generated a keypair — when the controller later reports
// the registration claimed, the returned certificate has no key to pair with,
// and the steward is orphaned (no way to recover: the pending record is single-
// claim and a fresh Register with the same device_id is rejected as a
// duplicate). Persisting it here lets registerAndConnect call
// registration.HTTPClient.ResumePendingClientKey before resuming the poll, so
// the eventual claim completes exactly as it would have in the original
// process. Stored in cleartext at 0600 like the identity file above and the
// client key cert.Manager persists once registration completes
// (pkg/cert/storage.go) — this is the same file-permission-protected pattern
// already used for the steward's ongoing mTLS identity, not a new class of
// on-disk secret. May be empty when read from a pending-state file written
// before this field existed; callers must treat that as "cannot resume,
// re-register" rather than silently connecting without mTLS.
type PendingState struct {
	PendingID    string `json:"pending_id"`
	ClientKeyPEM string `json:"client_key_pem,omitempty"`
}

// refreshPendingStateFileName holds a re-admission request the controller queued
// for approval: its pending ID and the private key of the CSR it submitted, so a
// later claim can pair the approved certificate with that key (Issue #4532).
// Same 0600 file-permission protection as the registration pending state.
const refreshPendingStateFileName = "steward-refresh-pending.json"

func saveRefreshPendingState(dir string, state PendingState) error {
	return writePendingStateFile(dir, refreshPendingStateFileName, state)
}

func loadRefreshPendingState(dir string) (*PendingState, error) {
	return readPendingStateFile(dir, refreshPendingStateFileName)
}

func clearRefreshPendingState(dir string) error {
	path := filepath.Join(dir, refreshPendingStateFileName)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear refresh pending state file: %w", err)
	}
	return nil
}

// savePendingState writes state to dir/steward-pending.json with permissions 0600.
// The write is atomic: content goes to a temp file then renamed into place.
func savePendingState(dir string, state PendingState) error {
	return writePendingStateFile(dir, pendingStateFileName, state)
}

// writePendingStateFile writes state to dir/name with permissions 0600. The write
// is atomic: content goes to a temp file then renamed into place.
func writePendingStateFile(dir, name string, state PendingState) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create pending state dir: %w", err)
	}
	data, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("marshal pending state: %w", err)
	}
	path := filepath.Join(dir, name)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return fmt.Errorf("write pending state file: %w", err)
	}
	if err := atomicfile.AtomicReplace(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit pending state file: %w", err)
	}
	return nil
}

// loadPendingState reads dir/steward-pending.json.
// Returns (nil, nil) when the file does not exist — caller performs fresh registration.
// Returns (nil, err) on read/parse failure.
func loadPendingState(dir string) (*PendingState, error) {
	return readPendingStateFile(dir, pendingStateFileName)
}

// readPendingStateFile reads dir/name; (nil, nil) when it does not exist.
func readPendingStateFile(dir, name string) (*PendingState, error) {
	path := filepath.Join(dir, name)
	// #nosec G304 -- dir is the steward's private identity directory and the
	// pending-state filename is a fixed internal constant.
	data, err := atomicfile.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read pending state file: %w", err)
	}
	var state PendingState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("pending state file corrupt (JSON parse failed): %w", err)
	}
	if state.PendingID == "" {
		return nil, fmt.Errorf("pending state file missing pending_id")
	}
	return &state, nil
}

// clearPendingState removes dir/steward-pending.json if it exists.
// Returns nil when the file does not exist (no-op).
func clearPendingState(dir string) error {
	path := filepath.Join(dir, pendingStateFileName)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear pending state file: %w", err)
	}
	return nil
}

// identityFileName is the name of the on-disk steward identity file,
// stored alongside the cert store in defaultCertStoreDir().
const identityFileName = "steward-identity.json"

// StewardIdentity is the persisted record written after first HTTP registration
// and read on subsequent startups to skip re-registration.
// The client private key is NOT stored here; it lives in the cert store.
// A tampered transport address fails the mTLS server-cert check against the
// stored CA PEM; a tampered steward/tenant ID is overridden by the
// authenticated-CN-wins contract on the controller side.
//
// ServerCertPEM and SigningCertPEMs are the controller's signature-verification
// certificates. They are persisted so the reconnect path can verify signed
// sync_config commands without HTTP re-registration — without them the steward
// reconnects but silently rejects every signed command and stops converging.
//
// SigningCertPEM (singular) is kept for backward-compatible reading of identity
// files written before multi-cert support. loadIdentity migrates it into
// SigningCertPEMs automatically on read.
//
// TrustMode and CAPinFingerprint record the trust anchor established at enrollment
// (ADR-013 §3). The downgrade guard uses these to ensure trust is never silently
// weakened across restarts or re-enrollments.
type StewardIdentity struct {
	StewardID        string     `json:"steward_id"`
	TenantID         string     `json:"tenant_id"`
	TransportAddress string     `json:"transport_address"`
	CACertPEM        string     `json:"ca_cert_pem"`
	ServerCertPEM    string     `json:"server_cert_pem,omitempty"`
	SigningCertPEM   string     `json:"signing_cert_pem,omitempty"`   // backward compat: single cert (legacy)
	SigningCertPEMs  []string   `json:"signing_cert_pems,omitempty"`  // Issue #1816: mutable rotation set
	OverlapExpiresAt *time.Time `json:"overlap_expires_at,omitempty"` // Issue #1816: rotation overlap deadline
	// Device identity fields (Issue #2094): stable across mTLS cert rotations.
	DeviceID       string `json:"device_id,omitempty"`        // 64-char lowercase hex SHA-256 of Ed25519 public key
	IdentityKeyPub string `json:"identity_key_pub,omitempty"` // base64 public key: raw 32 bytes (ed25519) or PKIX DER (ecdsa-p256)
	// KeyAlgorithm and KeyProtectionLevel record the device key's algorithm and
	// where it lives. identity.Open reads KeyProtectionLevel: a hardware value
	// means the file backend is never used for this steward (ADR-011 Amendment 3).
	KeyAlgorithm       string `json:"key_algorithm,omitempty"`
	KeyProtectionLevel string `json:"key_protection_level,omitempty"`
	// Trust anchor fields (ADR-013 §3, Issue #1517).
	TrustMode        string `json:"trust_mode,omitempty"`         // "compile-baked", "install-pinned", "tofu"
	CAPinFingerprint string `json:"ca_pin_fingerprint,omitempty"` // SHA-256 hex of pinned CA cert (install-pinned and TOFU)
	// PreviousTransportAddress is the address TransportAddress replaced when the
	// controller advertised a new one (Issue #6255). The stored-identity reconnect
	// tries it when the advertised address is unreachable. Empty when no address
	// has been learned; registration and re-admission write identities without it.
	PreviousTransportAddress string `json:"previous_transport_address,omitempty"`
}

// identityUpdateMu serialises the read-modify-write persist callbacks below. The
// controller sends a signing-certificate push and a transport-address
// advertisement back to back on every connect, and the steward runs the two
// handlers concurrently; without one lock each could load the file before the
// other saves and write its stale copy of the other's field back (Issue #6255).
var identityUpdateMu sync.Mutex

// updateStoredIdentity loads the identity in dir, applies mutate and saves it
// back, all under identityUpdateMu. mutate reports false when it changed nothing,
// in which case the file is not rewritten. what names the change in errors.
func updateStoredIdentity(dir, what string, mutate func(cur *StewardIdentity) bool) error {
	identityUpdateMu.Lock()
	defer identityUpdateMu.Unlock()
	cur, err := loadIdentity(dir)
	if err != nil {
		return fmt.Errorf("persist %s: load identity: %w", what, err)
	}
	if cur == nil {
		return fmt.Errorf("persist %s: identity not found", what)
	}
	if !mutate(cur) {
		return nil
	}
	return saveIdentity(dir, *cur)
}

// persistSigningTrust records the steward's signing-certificate set and the
// overlap expiry in the stored identity.
func persistSigningTrust(dir string, pems []string, at *time.Time) error {
	return updateStoredIdentity(dir, "signing cert", func(cur *StewardIdentity) bool {
		cur.SigningCertPEMs = pems
		cur.SigningCertPEM = "" // the older single-certificate field; the set supersedes it
		cur.OverlapExpiresAt = at
		return true
	})
}

// persistAdvertisedTransportAddress records a controller-advertised transport
// address in the stored identity, keeping the address it replaces as
// PreviousTransportAddress. It writes nothing when addr is already the stored
// address. The caller validates addr (Issue #6255).
func persistAdvertisedTransportAddress(dir, addr string) error {
	return updateStoredIdentity(dir, "transport address", func(cur *StewardIdentity) bool {
		if cur.TransportAddress == addr {
			return false
		}
		cur.PreviousTransportAddress = cur.TransportAddress
		cur.TransportAddress = addr
		return true
	})
}

// saveIdentity writes id to dir/steward-identity.json with permissions 0600
// (owner read/write only; no group or world access).
// The write is atomic: content goes to a temp file then renamed into place.
func saveIdentity(dir string, id StewardIdentity) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create identity dir: %w", err)
	}
	data, err := json.Marshal(id)
	if err != nil {
		return fmt.Errorf("marshal identity: %w", err)
	}
	path := filepath.Join(dir, identityFileName)
	// Each call writes its own temp file so concurrent saves never share a path:
	// a shared one let the shorter payload land over a longer one and let one
	// writer's rename consume another's temp file.
	f, err := os.CreateTemp(dir, identityFileName+".*.tmp")
	if err != nil {
		return fmt.Errorf("create identity temp file: %w", err)
	}
	tmp := f.Name()
	if err := writeSyncClose(f, data); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write identity file: %w", err)
	}
	if err := atomicfile.AtomicReplace(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit identity file: %w", err)
	}
	return nil
}

// writeSyncClose writes data to f, flushes it to stable storage, restricts it
// to owner read/write and closes it. f is closed on every path.
func writeSyncClose(f *os.File, data []byte) error {
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// loadIdentity reads dir/steward-identity.json.
// Returns (nil, nil) when the file does not exist — caller falls through to
// HTTP re-registration (first-run or manually deleted identity).
// Returns (nil, err) on read/parse failure — caller should log and fall through
// to HTTP re-registration; the corrupt file is not fatal.
//
// Backward compat: if SigningCertPEMs is empty and SigningCertPEM is set,
// SigningCertPEMs is seeded from the singular cert so callers need not handle
// the legacy field.
func loadIdentity(dir string) (*StewardIdentity, error) {
	path := filepath.Join(dir, identityFileName)
	// #nosec G304 -- dir is the steward's private identity directory and the
	// identity filename is a fixed internal constant.
	data, err := atomicfile.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read identity file: %w", err)
	}
	var id StewardIdentity
	if err := json.Unmarshal(data, &id); err != nil {
		return nil, fmt.Errorf("identity file corrupt (JSON parse failed): %w", err)
	}
	if id.StewardID == "" || id.TransportAddress == "" {
		return nil, fmt.Errorf("identity file missing required fields (steward_id or transport_address)")
	}
	// Migrate legacy single-cert field into the mutable slice on read.
	if len(id.SigningCertPEMs) == 0 && id.SigningCertPEM != "" {
		id.SigningCertPEMs = []string{id.SigningCertPEM}
	}
	return &id, nil
}

// cloneMarkerFileName records that this steward was refused as a copy and has
// re-keyed (ADR-034 §4). It holds the steward ID of the original, which the new
// device registers with as clone_of. It exists from the moment the device key is
// regenerated until the registration completes, so a crash in between resumes
// registering with the NEW key and never falls back to the copied identity.
const cloneMarkerFileName = "steward-clone-of.json"

type cloneMarker struct {
	CloneOf string `json:"clone_of"`
	// Reason is the clone_reason sent with the registration. Empty for an
	// ordinary copy; cloneReasonBrokenTrust for the broken-trust fallback, whose
	// marker also outlives the registration until a link rebinds the old ID.
	Reason string `json:"reason,omitempty"`
	// Rekey is set while the device key still has to be regenerated and the old
	// identity discarded (broken-trust only). It is cleared once both are done,
	// so a restart never mints a second device.
	Rekey bool `json:"rekey,omitempty"`
	// PinnedRoot is the fingerprint of the controller root the discarded identity
	// was pinned to and TrustMode the mode it recorded. The new registration must
	// name that root (controller_root.go). A marker may hold neither.
	PinnedRoot string `json:"pinned_root,omitempty"`
	TrustMode  string `json:"trust_mode,omitempty"`
}

// saveCloneMarker records an ordinary copy, with the root the stored identity is
// pinned to.
func saveCloneMarker(dir, cloneOf string) error {
	return saveCloneMarkerDetail(dir, withPinnedRoot(dir, cloneMarker{CloneOf: cloneOf}))
}

func saveCloneMarkerDetail(dir string, m cloneMarker) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create clone marker dir: %w", err)
	}
	data, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("marshal clone marker: %w", err)
	}
	path := filepath.Join(dir, cloneMarkerFileName)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return fmt.Errorf("write clone marker: %w", err)
	}
	if err := atomicfile.AtomicReplace(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit clone marker: %w", err)
	}
	return nil
}

// loadCloneMarker returns the marker, or (nil, nil) when none exists. An
// unreadable or corrupt marker is an error: the caller must not guess.
func loadCloneMarker(dir string) (*cloneMarker, error) {
	// #nosec G304 -- fixed file name under the steward's private identity directory.
	data, err := atomicfile.ReadFile(filepath.Join(dir, cloneMarkerFileName))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read clone marker: %w", err)
	}
	var m cloneMarker
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("clone marker corrupt: %w", err)
	}
	return &m, nil
}

func clearCloneMarker(dir string) error {
	if err := os.Remove(filepath.Join(dir, cloneMarkerFileName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear clone marker: %w", err)
	}
	return nil
}

// clearStoredIdentity removes the stored identity file. After a copy is refused
// the file describes the original device, not this one.
func clearStoredIdentity(dir string) error {
	if err := os.Remove(filepath.Join(dir, identityFileName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("clear identity file: %w", err)
	}
	return nil
}

// withRotatedIdentityKey returns id with its device identity key replaced by pub.
// The steward ID, tenant, transport address, trust anchor and every other stored
// field stay as they are: a repair's response carries a certificate and chain
// only, and an absent field keeps its stored value.
func withRotatedIdentityKey(id StewardIdentity, alg identity.Algorithm, level identity.ProtectionLevel, pub crypto.PublicKey) (StewardIdentity, error) {
	encoded, err := identity.EncodePublicKey(alg, pub)
	if err != nil {
		return id, fmt.Errorf("encode rotated identity key: %w", err)
	}
	deviceID, err := identity.ComputeDeviceID(alg, pub)
	if err != nil {
		return id, fmt.Errorf("derive rotated device ID: %w", err)
	}
	id.IdentityKeyPub, id.DeviceID = encoded, deviceID
	id.KeyAlgorithm, id.KeyProtectionLevel = string(alg), string(level)
	return id, nil
}

// withoutExposedTrust returns id without the trust material that may have been
// written while the data folder was exposed: the controller's pushed signing
// certificates. They are fetched again after the return to trusted. The pinned CA
// is handled separately (reanchoredCA) because the steward cannot reach the
// controller without one.
func withoutExposedTrust(id StewardIdentity) StewardIdentity {
	id.ServerCertPEM = ""
	id.SigningCertPEM = ""
	id.SigningCertPEMs = nil
	id.OverlapExpiresAt = nil
	return id
}

// reanchoredCA returns the CA the identity keeps after a repair: the stored CA
// when it re-derives to the identity's pin, else the CA rebuilt from the install
// source when that verifies against the pin. It fails when neither does, because
// a CA the pin does not vouch for must not be kept.
func reanchoredCA(id *StewardIdentity, logger logging.Logger) (string, error) {
	if id.CAPinFingerprint == "" {
		return "", errors.New("the identity records no CA pin to re-anchor the CA to")
	}
	if canonical, err := verifyPersistedCA(id.CACertPEM, id.CAPinFingerprint); err == nil {
		return canonical, nil
	}
	if rebuilt := reconstructPinnedCA(id, logger); rebuilt != "" {
		return rebuilt, nil
	}
	return "", errors.New("the stored CA does not verify against its pin and no install source can replace it")
}
