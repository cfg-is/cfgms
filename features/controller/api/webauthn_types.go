// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Issue #2782: WebAuthn passkey / FIDO2 registration — type definitions.
// Issue #2784: presence-token types and constants.
// Issue #2993: passkey login session types.
package api

import (
	"bytes"
	"sync/atomic"
	"time"

	"github.com/go-webauthn/webauthn/metadata"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/cfgis/cfgms/pkg/softauthn"
)

// WebAuthnCredential is a stored WebAuthn passkey / FIDO2 credential record.
// Only public-key material is persisted — the server never holds the private key.
//
// Storage decision (required explicit call by the issue): credentials are stored
// in the account secrets-store metadata entry, keeping one persistence path per
// account record. Rationale: WebAuthn credentials are public keys — they do not need
// secret storage (ADR-021 Non-Goals). The secrets-store seam is chosen for
// implementation simplicity (one record, one persistence path).
type WebAuthnCredential struct {
	ID             []byte     `json:"id"`
	PublicKey      []byte     `json:"public_key"`
	SignCount      uint32     `json:"sign_count"`
	Transport      []string   `json:"transport,omitempty"`
	Label          string     `json:"label,omitempty"`
	RegisteredAt   time.Time  `json:"registered_at"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`    // nil = never used after registration; updated by assertion handlers
	BackupEligible bool       `json:"backup_eligible,omitempty"` // W3C WebAuthn BE flag (stored at registration)
	BackupState    bool       `json:"backup_state,omitempty"`    // W3C WebAuthn BS flag (stored at registration)

	// AAGUID is the authenticator model identifier the authenticator reported at
	// registration (16 bytes; all zero when it reports none). With attestation
	// "none" it is self-asserted, so it labels the credential but proves nothing.
	AAGUID []byte `json:"aaguid,omitempty"`
	// AttestationFormat is the attestation statement format ("none", "packed", ...)
	// of the registration response.
	AttestationFormat string `json:"attestation_format,omitempty"`

	// TPMAttestation is set only when the controller verified, at registration, that
	// the credential key lives in a TPM whose endorsement certificate chains to a
	// configured manufacturer root (Issue #6227, ADR-021 Amendment 12). It is written
	// by the server from its own verification, never from a client claim. A root agent
	// account's credential without it is not usable.
	TPMAttestation *TPMAttestationRecord `json:"tpm_attestation,omitempty"`

	// selfAttested is set by newStoredCredential when the library verified a "packed"
	// self attestation (WebAuthn §8.2): a signature by the credential key itself over
	// the registration, which proves the registrant held the private key. It is never
	// persisted; only the registration route that checks it reads it (Epic #6825).
	selfAttested bool
}

// TPMAttestationRecord is the endorsement-certificate identity of the TPM that holds a
// credential key, recorded when the registration's TPM attestation verified. Manufacturer,
// model and firmware come from the certificate's TCG device attributes and are empty when
// the certificate carries none; issuer, serial and the key hash are always set.
type TPMAttestationRecord struct {
	EKManufacturer string    `json:"ek_manufacturer,omitempty"`
	EKModel        string    `json:"ek_model,omitempty"`
	EKFirmware     string    `json:"ek_firmware,omitempty"`
	EKIssuer       string    `json:"ek_issuer"`
	EKSerial       string    `json:"ek_serial"`
	EKPublicSHA256 string    `json:"ek_public_sha256"` // hex SHA-256 of the PKIX-encoded EK public key
	VerifiedAt     time.Time `json:"verified_at"`
}

// tpmAttested reports whether the controller recorded a verified TPM attestation for
// the credential.
func (c WebAuthnCredential) tpmAttested() bool {
	return c.TPMAttestation != nil
}

// isSoftwareAuthenticator reports whether the credential's recorded AAGUID equals
// softauthn.AAGUID. The AAGUID is self-asserted under attestation "none", so this
// is a label, not proof of what produced the credential.
func (c WebAuthnCredential) isSoftwareAuthenticator() bool {
	return len(c.AAGUID) == len(softauthn.AAGUID) && bytes.Equal(c.AAGUID, softauthn.AAGUID[:])
}

// hasSoftwareCredential reports whether any registered credential carries the
// CFGMS software-authenticator AAGUID. The AAGUID is self-asserted, so the result
// is a label for policy decisions, not proof.
func (a *account) hasSoftwareCredential() bool {
	for _, c := range a.Credentials {
		if c.isSoftwareAuthenticator() {
			return true
		}
	}
	return false
}

// newStoredCredential builds the stored record for a credential the library has
// just verified at registration. Both registration-finish handlers use it so the
// field copy exists in one place.
func newStoredCredential(cred *webauthn.Credential, label string, now time.Time) WebAuthnCredential {
	transports := make([]string, 0, len(cred.Transport))
	for _, t := range cred.Transport {
		transports = append(transports, string(t))
	}
	return WebAuthnCredential{
		ID:                cred.ID,
		PublicKey:         cred.PublicKey,
		SignCount:         cred.Authenticator.SignCount,
		Transport:         transports,
		Label:             label,
		RegisteredAt:      now,
		BackupEligible:    cred.Flags.BackupEligible,
		BackupState:       cred.Flags.BackupState,
		AAGUID:            append([]byte(nil), cred.Authenticator.AAGUID...),
		AttestationFormat: cred.AttestationFormat,
		// The library sets AttestationType to "basic_surrogate" only after it verified
		// a packed statement with no x5c against the credential public key.
		selfAttested: cred.AttestationFormat == string(protocol.AttestationFormatPacked) &&
			cred.AttestationType == string(metadata.BasicSurrogate),
	}
}

// webAuthnSessionTTL is the maximum age of a pending WebAuthn registration session.
// Challenges older than this are refused (challenge freshness enforcement).
const webAuthnSessionTTL = 5 * time.Minute

// WebAuthnRegisterFinishResponse is returned on successful credential registration.
// Only the credential ID and metadata are returned — no private-key-adjacent material
// (the server never holds the private key; this response confirms what was stored).
type WebAuthnRegisterFinishResponse struct {
	CredentialID []byte    `json:"credential_id"`
	Label        string    `json:"label,omitempty"`
	RegisteredAt time.Time `json:"registered_at"`
}

// WebAuthnCredentialInfo is the public view of a registered credential, returned
// by the list endpoint. The public key bytes are omitted — credential ID, label,
// transport hints, registration timestamp, and last-used timestamp are sufficient
// for display and revocation.
type WebAuthnCredentialInfo struct {
	ID           string     `json:"id"` // base64url-encoded credential ID
	Label        string     `json:"label,omitempty"`
	Transport    []string   `json:"transport,omitempty"`
	RegisteredAt time.Time  `json:"registered_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"` // nil = never used after registration

	// DeviceType is a Transport heuristic (attachment is not stored):
	// "platform" (transports include internal), "security_key" (usb/nfc/ble),
	// "phone_or_other" (hybrid), or "unknown" (empty or unrecognised).
	DeviceType string `json:"device_type"`
	// Synced is the stored W3C BS (backup state) flag.
	Synced bool `json:"synced"`
	// SyncCapable is the stored W3C BE (backup eligible) flag.
	SyncCapable bool `json:"sync_capable"`
	// AAGUID is the hex-encoded authenticator AAGUID recorded at registration;
	// empty for credentials registered before it was recorded.
	AAGUID string `json:"aaguid,omitempty"`
	// Software is true when the recorded AAGUID equals softauthn.AAGUID. It is a
	// label derived from a self-asserted value, not proof of the authenticator.
	Software bool `json:"software"`
	// TPMAttested is true when the controller verified at registration that the key
	// lives in a TPM (Issue #6227). A root agent account's credential that is not
	// TPM-attested is listed but cannot be used.
	TPMAttested bool `json:"tpm_attested"`
	// Current is true for the credential that last proved the caller's web session.
	// Always false for Bearer, API-key and mTLS callers (no web session).
	Current bool `json:"current"`
}

// Passkey device types reported by the credential list.
const (
	passkeyDevicePlatform    = "platform"
	passkeyDeviceSecurityKey = "security_key"
	passkeyDevicePhoneOther  = "phone_or_other"
	passkeyDeviceUnknown     = "unknown"
)

// maxPasskeyLabelLen is the maximum rune length of a passkey label.
const maxPasskeyLabelLen = 64

// WebAuthnRenameRequest is the body of PATCH /api/v1/accounts/{username}/webauthn/credentials/{credential_id}.
type WebAuthnRenameRequest struct {
	Label string `json:"label"`
}

// WebAuthnListResponse is returned by GET /api/v1/accounts/{username}/webauthn/credentials.
type WebAuthnListResponse struct {
	Username    string                   `json:"username"`
	Credentials []WebAuthnCredentialInfo `json:"credentials"`
}

// presenceTokenTTL is the maximum age of a minted presence token. Tokens older than
// this are rejected even if they haven't been consumed yet. The short window enforces
// ADR-021 Decision 4: "fresh per action, not per session."
const presenceTokenTTL = 30 * time.Second

// presenceTokenRecord is a single entry in the server's presenceTokens sync.Map.
// It is keyed by the SHA-256 hex hash of the raw token value. The token itself is
// never stored — only the hash — to limit exposure if the map were somehow dumped.
//
// Single-use contract: the entry is deleted via LoadAndDelete at first use. Expiry is
// enforced independently so that unconsumed tokens are refused after presenceTokenTTL
// even if they were not loaded (client may never send the request).
//
// boundMethod/boundPath/boundBodyHash/boundPermissionID bind the token to one action
// (Issues #4287 and #5142, ADR-021 Amendment 7): the exact HTTP method, path,
// request-body hash and permission ID of the guarded request. Both mint paths set
// them — the CLI presence relay (handlePresenceFinish's cli_presence_request_id path)
// from the lodged request, and the browser step-up flow (StepUpModal.tsx) from the
// binding named at presence/begin. requirePermission refuses a token with an empty
// binding, and any token presented for a different request.
type presenceTokenRecord struct {
	principalID string
	expires     time.Time

	boundMethod       string
	boundPath         string
	boundBodyHash     string
	boundPermissionID string
}

// WebAuthnPresenceFinishResponse is returned by POST /api/v1/webauthn/presence/finish
// when the assertion is successfully verified. The token must be attached as the
// X-Presence-Token header on the guarded request within presenceTokenTTL seconds.
type WebAuthnPresenceFinishResponse struct {
	PresenceToken string `json:"presence_token"`
	ExpiresIn     int    `json:"expires_in_seconds"` // informational; server enforces TTL
}

// StepUpElevateFinishResponse is returned by POST /api/v1/webauthn/elevate/finish
// on successful step-up elevation. The assurance field echoes the new session assurance.
type StepUpElevateFinishResponse struct {
	Assurance  string    `json:"assurance"`
	ElevatedAt time.Time `json:"elevated_at"`
}

// cookiePasskeyCeremony is the short-lived HttpOnly ceremony-binding cookie set by
// handlePasskeyLoginBegin. Its value is the ceremony ID that keys the pending session
// in s.passkeyLoginSessions. SameSite=Strict means it is never sent cross-site,
// providing CSRF protection on the finish endpoint without a separate CSRF check.
const cookiePasskeyCeremony = "__Host-cfgms_passkey_ceremony"

// passkeyLoginCeremonyMaxAge is the TTL for the ceremony cookie and the pending session.
const passkeyLoginCeremonyMaxAge = 5 * 60 // 5 minutes in seconds

// passkeyLoginSession holds state for an in-progress passkey login ceremony.
// Stored in s.passkeyLoginSessions keyed by ceremonyID. Single-use: deleted via
// LoadAndDelete at the start of handlePasskeyLoginFinish regardless of outcome.
type passkeyLoginSession struct {
	data         webauthn.SessionData
	expires      time.Time
	accountID    string // account username; empty for discoverable (usernameless) flow
	discoverable bool

	// Issue #4572: the begin caller's s.clientIPKey and the per-client pending counter
	// its slot was reserved on; released on finish or sweep. clientSlot is nil for a
	// session stored without a reservation.
	clientKey  string
	clientSlot *atomic.Int64

	// beginWindowID identifies the cluster begin-count window this ceremony's begin
	// was counted in (see reservePasskeyLoginBegin). Zero when no begin was counted
	// against a client key, in which case a successful login credits nothing.
	beginWindowID int64
}

// PasskeyLoginBeginRequest is the optional POST /api/v1/web/passkey/login/begin body.
// Username is optional — omitting it initiates a discoverable (usernameless) ceremony.
type PasskeyLoginBeginRequest struct {
	Username string `json:"username,omitempty"`
}

// PasskeyLoginFinishResponse is returned on successful passkey login. Contains the
// authenticated username and tenant scope so the frontend can initialise
// TenantScopeProvider and display the principal (Issue #2919, #2993).
type PasskeyLoginFinishResponse struct {
	OK        bool   `json:"ok"`
	Username  string `json:"username"`
	TenantID  string `json:"tenant_id"`
	RootScope bool   `json:"root_scope"`
	// ExpiresAt is the session's absolute expiry (RFC 3339). The session cookie
	// is HttpOnly, so this is how the UI learns the remaining lifetime.
	ExpiresAt time.Time `json:"expires_at"`
}
