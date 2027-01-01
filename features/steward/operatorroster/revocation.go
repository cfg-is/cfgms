// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
//
// Package operatorroster provides the steward-side consumer of the controller's
// signed operator-certificate revocation manifest (Issue #3699, layering onto the
// manifest introduced by Issue #3691).
//
// Prior to this package, a steward's operator-certificate verification
// (execute_script.go's verifyOperatorCert, hardened by Issues #3694/#3696) checks
// the certificate's CA chain, client-auth EKU, expiry, and payload-signing marker —
// but has no way to detect that a certificate, while still cryptographically valid,
// has since been revoked. Checking that live against the controller on every
// command would make execution availability depend on a live controller round trip
// for a case (assessed threat: a leaked/stolen operator credential) that is exactly
// when the controller may be unreachable or the connection compromised. Instead, a
// steward independently verifies the controller's signed manifest
// (features/controller/api/handlers_revocation_manifest.go) against its own pinned
// CA root — the same controllerCARoots chain-of-trust verifyOperatorCert already
// uses — and answers IsRevoked from the last manifest it verified for itself, never
// from an unsigned, live controller claim.
//
// Delivery (Issue #4400): features/steward/client/client_transport.go's
// setupCommandHandler builds the manifest URL (fetch.go's BuildManifestURL) and starts
// a ManifestRefresher (refresher.go) against the controller's steward-authenticated,
// per-steward-filtered manifest endpoint (features/controller/api/
// handlers_revocation_manifest.go's handleGetStewardRevocationManifest,
// GET /api/v1/public/steward-revocation-manifest) — a separate route from the
// fleet-wide, certificate:list-gated GET /api/v1/certificates/revocation-manifest a
// steward certificate cannot reach, since the controller only derives a REST principal
// from an mTLS certificate carrying the CFGMS admin marker, which a steward certificate
// never carries. Epic #3571, previously cited here as the tracker for this gap, is
// closed with all sub-issues complete and did not add this delivery path; #4400 is the
// issue that did.
//
// This package cannot import features/controller/api (controller-only), so the wire
// shapes it verifies are duplicated here field-for-field, matching json tag and
// field order exactly, mirroring the same constraint and pattern already
// established by features/steward/commands/webauthn_credential_verifier.go (Issue
// #3697) for the same manifest.
package operatorroster

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"crypto/x509"
	"encoding/pem"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/config/stewardtypes"
	stewardtrust "github.com/cfgis/cfgms/pkg/modules/trust"
)

// ManifestMaxAge bounds how old a signed manifest may be when it is used to authorize
// execution. Without an upper bound the manifest is a bearer artifact that never
// expires: revoking a compromised credential (or removing it from a roster) could
// never take effect on a steward that holds, or can only be shown, an older copy.
// Above the operator envelope's own 5-minute validity so a legitimately-signed
// envelope never outlives the manifest fetched alongside it. The WebAuthn credential
// roster, the X.509 signer roster and the revocation check all use this one bound.
const ManifestMaxAge = 15 * time.Minute

// ErrRevocationStateUnknown is returned by CheckRevocation when the verifier holds no
// verified manifest, or only one older than ManifestMaxAge: the steward cannot say
// whether a certificate has been revoked, so it must not accept it.
var ErrRevocationStateUnknown = errors.New("revocation state unknown")

// ErrCertificateRevoked is returned by CheckRevocation for a serial the last verified
// manifest lists as revoked.
var ErrCertificateRevoked = errors.New("operator certificate has been revoked")

// revocationManifestKind mirrors RevocationManifestKind in
// features/controller/api/handlers_revocation_manifest.go.
const revocationManifestKind = "operator-cert-revocation"

// maxManifestBytes bounds how much of the HTTP response FetchAndVerify reads before
// giving up, so a misbehaving or compromised controller cannot force this steward to
// buffer an unbounded body in memory.
const maxManifestBytes = 4 * 1024 * 1024

// authorizedWebAuthnCredential mirrors
// features/controller/api.AuthorizedWebAuthnCredential field-for-field (Issue #3697).
// This package consumes none of these fields — it exists solely so the manifest
// round-trips losslessly through json.Unmarshal/json.Marshal in VerifyManifest.
type authorizedWebAuthnCredential struct {
	Kind         string   `json:"kind"`
	CredentialID []byte   `json:"credential_id"`
	PublicKey    []byte   `json:"public_key"`
	TenantID     string   `json:"tenant_id"`
	RootScope    bool     `json:"root_scope"`
	Grants       []string `json:"grants"`
	// CoveredTenantIDs are the IDs of TenantID's descendant tenants, resolved by the
	// controller from the tenant tree's ParentID ancestry (ADR-025 A1.1: a tenant ID
	// is a single token and never carries its ancestry). A steward has no tenant
	// store, so this signed list is its only evidence that its tenant sits beneath
	// TenantID; absent, the entry covers TenantID alone.
	CoveredTenantIDs []string `json:"covered_tenant_ids,omitempty"`
}

// webauthnRelyingParty mirrors features/controller/api.WebAuthnRelyingParty
// field-for-field (Issue #3697), for the same round-trip-fidelity reason as
// authorizedWebAuthnCredential.
type webauthnRelyingParty struct {
	ID      string   `json:"id"`
	Origins []string `json:"origins"`
}

// revocationManifest mirrors features/controller/api.RevocationManifest field-for-field
// (name, order, json tags) — ALL seven fields, not just the ones this package reads.
//
// Completeness is a correctness requirement, not tidiness. The controller signs
// json.Marshal of the full struct (handlers_revocation_manifest.go's
// signRevocationManifest), and VerifyManifest re-marshals the struct it unmarshalled to
// recompute the bytes the signature is checked against. encoding/json silently drops
// JSON members with no matching struct field, so any omitted field makes that round trip
// lossy and strict-mode verification fails with "signature does not match data" against
// every manifest that carries the omitted member. AuthorizedWebAuthnCredentials and
// WebAuthnRelyingParty are populated on the same manifest object before signing whenever
// the controller has WebAuthn configured (Issue #3697) — a routine, already-shipped
// production configuration — so omitting them here broke strict mode outright. Same
// constraint and same resolution as webauthn_credential_verifier.go's
// revocationManifestPayload, which mirrors this struct for its own copy of the payload.
type revocationManifest struct {
	Kind                          string                         `json:"kind"`
	Version                       int64                          `json:"version"`
	IssuedAt                      time.Time                      `json:"issued_at"`
	RevokedSerials                []string                       `json:"revoked_serials"`
	AuthorizedWebAuthnCredentials []authorizedWebAuthnCredential `json:"authorized_webauthn_credentials,omitempty"`
	WebAuthnRelyingParty          *webauthnRelyingParty          `json:"webauthn_relying_party,omitempty"`
	AuthorizedX509Signers         []AuthorizedX509Signer         `json:"authorized_x509_signers,omitempty"`
}

// signedRevocationManifest mirrors SignedRevocationManifest.
type signedRevocationManifest struct {
	Manifest             revocationManifest         `json:"manifest"`
	Signature            *signature.ConfigSignature `json:"signature"`
	SignerCertificatePEM string                     `json:"signer_certificate_pem"`
}

// RevocationVerifier independently verifies a controller-signed revocation manifest
// and answers IsRevoked from the last manifest it accepted for itself. It holds no
// network client of its own — FetchAndVerify takes the caller's already-configured
// mTLS *http.Client, so this package neither builds TLS material nor depends on
// features/steward/client.
type RevocationVerifier struct {
	// forceStrict makes every manifest verify as strict whatever mode the caller
	// passes (WithForcedStrict).
	forceStrict bool

	mu            sync.RWMutex
	caRoots       *x509.CertPool
	intermediates *x509.CertPool
	hasVerified   bool
	lastVersion   int64
	newestIssued  time.Time
	revoked       map[string]struct{}
	x509Roster    x509RosterState
}

// RevocationOption tunes NewRevocationVerifier.
type RevocationOption func(*RevocationVerifier)

// WithForcedStrict makes the verifier chain-verify every manifest signer against
// its roots whatever module trust mode the caller passes, bypass included. A
// locked steward uses it so a data-folder module_trust.mode cannot weaken the
// check.
func WithForcedStrict() RevocationOption {
	return func(v *RevocationVerifier) { v.forceStrict = true }
}

// SetTrust replaces the roots (and optional intermediates) the manifest signer
// is chain-verified against. The caller must already have validated the roots
// against its own anchor; this verifier trusts what it is handed.
func (v *RevocationVerifier) SetTrust(roots, intermediates *x509.CertPool) {
	v.mu.Lock()
	v.caRoots = roots
	v.intermediates = intermediates
	v.mu.Unlock()
}

// NewestIssuedAt returns the issuance instant of the newest manifest this
// verifier accepted, and false when it has accepted none. The instant is signed
// by the controller, so replaying an old manifest does not advance it.
func (v *RevocationVerifier) NewestIssuedAt() (time.Time, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.newestIssued, v.hasVerified
}

// NewRevocationVerifier returns a RevocationVerifier that chain-verifies a
// manifest's signer against caRoots in strict mode. caRoots should be the same
// controller CA pool verifyOperatorCert already verifies operator certificates
// against — a manifest and the certificates it revokes come from the same issuing
// authority. A nil caRoots is accepted rather than panicking, so a steward not yet
// holding a usable CA bundle can still construct the verifier (CheckRevocation then
// refuses every certificate as "revocation state unknown" until a manifest verifies); VerifyManifest then rejects every strict-mode
// manifest outright (see its nil-roots guard — a nil pool must never reach
// x509.VerifyOptions.Roots, where it would mean "use the host's system roots").
func NewRevocationVerifier(caRoots *x509.CertPool, opts ...RevocationOption) *RevocationVerifier {
	v := &RevocationVerifier{caRoots: caRoots}
	for _, opt := range opts {
		opt(v)
	}
	return v
}

// VerifyManifest parses raw as a signedRevocationManifest and, depending on mode,
// independently verifies its authenticity before applying it — mirroring
// stewardtrust.StewardTrustEnforcer.VerifyForLoad's mode-dispatch structure:
//
//   - strict: the manifest's SignerCertificatePEM must chain to caRoots with a
//     CodeSigning EKU (the same purpose the controller's signing certificate is
//     issued for — features/controller/api/handlers_revocation_manifest.go's
//     signRevocationManifest), and Signature must verify against it. A manifest
//     signed by a key that does not chain to the pinned root is rejected even if
//     the controller serving it claims validity — this steward never takes the
//     controller's live word for it.
//   - controller: the manifest is applied without independently verifying its
//     signature — this steward has already decided (module_trust.mode: controller)
//     to trust the controller's own judgment for other artifacts, so it does the
//     same here. Anti-rollback still applies.
//   - bypass: a genuine no-op, matching StewardTrustEnforcer's bypass mode
//     (development use only; an error in a build without cfgms_dev_bypass) — the manifest is not applied and IsRevoked is
//     unaffected.
//
// In strict and controller mode, a manifest whose Version is lower than the last
// one this verifier accepted is rejected (anti-rollback): RevokedSerials only ever
// grows (features/controller/api's Manager.Revoke has no un-revoke primitive), so
// an attacker replaying an older, still-validly-signed manifest is presenting one
// that is missing revocations the steward has already learned about.
func (v *RevocationVerifier) VerifyManifest(raw []byte, mode stewardtrust.TrustMode) error {
	if v.forceStrict {
		mode = stewardtypes.ModuleTrustModeStrict
	}
	switch mode {
	case stewardtypes.ModuleTrustModeBypass:
		if !stewardtypes.ModuleTrustBypassAllowed() {
			return fmt.Errorf("module trust mode %q is unavailable in a release build", mode)
		}
		return nil
	case stewardtypes.ModuleTrustModeController, stewardtypes.ModuleTrustModeStrict:
		// fall through to the shared parse/apply path below.
	default:
		return fmt.Errorf("unknown module trust mode: %q", mode)
	}

	var manifest signedRevocationManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return fmt.Errorf("invalid signed revocation manifest: %w", err)
	}
	if manifest.Manifest.Kind != revocationManifestKind {
		return fmt.Errorf("unexpected manifest kind %q", manifest.Manifest.Kind)
	}

	signerVerified, err := v.verifyManifestSigner(&manifest, mode)
	if err != nil {
		return err
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.hasVerified && manifest.Manifest.Version < v.lastVersion {
		return fmt.Errorf("manifest version %d is older than last-verified version %d (anti-rollback)",
			manifest.Manifest.Version, v.lastVersion)
	}
	// Union with whatever this verifier already believed revoked, never a
	// wholesale replacement. RevokedSerials only ever grows on the controller
	// side (Manager.Revoke has no un-revoke primitive — see the doc comment
	// above), so a legitimate newer manifest is always a superset of the last
	// one accepted; the anti-rollback check above only catches a *version*
	// number going backwards. A manifest that carries a higher version but an
	// incomplete RevokedSerials list — a controller-side bug, a buggy relay,
	// or (in "controller" mode, which never chain-verifies the signer) a
	// compromised controller briefly serving bad data — must not be allowed
	// to silently un-revoke a certificate this verifier already knew was bad.
	// Binding to current revocation state means the accepted state can only
	// expand.
	v.revoked = unionRevokedSerials(v.revoked, manifest.Manifest.RevokedSerials)
	v.lastVersion = manifest.Manifest.Version
	if manifest.Manifest.IssuedAt.After(v.newestIssued) {
		v.newestIssued = manifest.Manifest.IssuedAt
	}
	v.hasVerified = true
	if signerVerified {
		v.x509Roster.apply(manifest.Manifest.IssuedAt, manifest.Manifest.AuthorizedX509Signers)
	}
	return nil
}

// verifyManifestSigner reports whether the manifest's signer chained to the pinned roots and
// its signature verified. The X.509 signer roster is authority, not a revocation hint: it
// decides who may sign an operator payload, so it is only ever taken from a manifest that
// passed this check. Strict mode requires it (an error refuses the manifest); in controller
// mode the manifest is still applied for revocation, and its roster is kept only if the same
// check happens to succeed.
func (v *RevocationVerifier) verifyManifestSigner(manifest *signedRevocationManifest, mode stewardtrust.TrustMode) (bool, error) {
	err := v.verifyStrict(manifest)
	if mode == stewardtypes.ModuleTrustModeStrict && err != nil {
		return false, err
	}
	return err == nil, nil
}

// unionRevokedSerials returns a new set holding every serial in known and in serials.
func unionRevokedSerials(known map[string]struct{}, serials []string) map[string]struct{} {
	revoked := make(map[string]struct{}, len(known)+len(serials))
	for serial := range known {
		revoked[serial] = struct{}{}
	}
	for _, serial := range serials {
		revoked[serial] = struct{}{}
	}
	return revoked
}

// verifyStrict chain-verifies the manifest's signer against the pinned roots and
// checks the signature over the manifest.
func (v *RevocationVerifier) verifyStrict(manifest *signedRevocationManifest) error {
	// Strict mode verifies against the steward's own pinned controller root, and
	// only that root. x509.VerifyOptions treats a nil Roots as "use the system
	// roots or the platform verifier" (crypto/x509/verify.go), so passing a nil
	// pool through would silently widen strict mode to accept any manifest whose
	// signer chains to any platform-trusted CA with a CodeSigning EKU — the exact
	// opposite of this verifier's purpose. Refuse before building VerifyOptions so
	// a steward without a usable CA bundle fails closed and says why.
	v.mu.RLock()
	roots, intermediates := v.caRoots, v.intermediates
	v.mu.RUnlock()
	if roots == nil {
		return fmt.Errorf("strict mode requires pinned controller CA roots")
	}
	if manifest.Signature == nil {
		return fmt.Errorf("manifest carries no signature")
	}
	block, _ := pem.Decode([]byte(manifest.SignerCertificatePEM))
	if block == nil {
		return fmt.Errorf("no PEM block found in manifest signer certificate")
	}
	signerCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse manifest signer certificate: %w", err)
	}
	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	if _, err := signerCert.Verify(opts); err != nil {
		return fmt.Errorf("manifest signer certificate chain verification: %w", err)
	}
	verifier, err := signature.NewVerifierFromCertificate(signerCert)
	if err != nil {
		return fmt.Errorf("construct manifest verifier: %w", err)
	}
	manifestBytes, err := json.Marshal(manifest.Manifest)
	if err != nil {
		return fmt.Errorf("marshal manifest for verification: %w", err)
	}
	if err := verifier.Verify(manifestBytes, manifest.Signature); err != nil {
		return fmt.Errorf("manifest signature verification failed: %w", err)
	}
	return nil
}

// IsRevoked reports whether serial (an x509 certificate serial number in the same
// decimal string form as (*big.Int).String() — the form
// pkg/cert.Manager.Revoke/ListRevoked and x509.Certificate.SerialNumber both
// produce) appears in the last manifest this verifier successfully verified. It is a
// pure membership test: it answers false when no manifest has been verified and
// applies no freshness bound, so it must NOT gate an authorization decision.
// CheckRevocation is the fail-closed check.
func (v *RevocationVerifier) IsRevoked(serial string) bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if !v.hasVerified {
		return false
	}
	_, revoked := v.revoked[serial]
	return revoked
}

// CheckRevocation is the fail-closed revocation check for authorizing an operator
// certificate. It returns nil only when this verifier holds a manifest verified for
// itself whose signed issuance instant is no more than ManifestMaxAge before now and
// that does not list serial. It returns ErrRevocationStateUnknown when no manifest
// has verified or the newest one is older than the bound, and ErrCertificateRevoked
// when serial is listed (a listed serial is refused whatever the manifest's age).
// Recovery is automatic: the next manifest that verifies refreshes the age.
func (v *RevocationVerifier) CheckRevocation(serial string, now time.Time) error {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if !v.hasVerified {
		return fmt.Errorf("%w: no revocation manifest has been verified", ErrRevocationStateUnknown)
	}
	if _, revoked := v.revoked[serial]; revoked {
		return ErrCertificateRevoked
	}
	if now.Sub(v.newestIssued) > ManifestMaxAge {
		return fmt.Errorf("%w: newest verified revocation manifest is older than the %s freshness window",
			ErrRevocationStateUnknown, ManifestMaxAge)
	}
	return nil
}

// FetchAndVerify fetches the signed revocation manifest from manifestURL using
// httpClient (the caller's already-configured mTLS client — this package builds no
// TLS material of its own) and verifies it via VerifyManifest.
func (v *RevocationVerifier) FetchAndVerify(ctx context.Context, httpClient *http.Client, manifestURL string, mode stewardtrust.TrustMode) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return fmt.Errorf("build revocation manifest request: %w", err)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetch revocation manifest: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch revocation manifest: unexpected status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestBytes+1))
	if err != nil {
		return fmt.Errorf("read revocation manifest response: %w", err)
	}
	if len(body) > maxManifestBytes {
		return fmt.Errorf("revocation manifest response exceeds maximum allowed size")
	}
	return v.VerifyManifest(body, mode)
}

// RunPeriodicRefresh calls FetchAndVerify once immediately (fetch-on-startup) and
// then every interval until ctx is cancelled. A fetch failure is logged via logFn
// (never fatal — the steward keeps operating on whatever manifest, if any, it last
// verified) and does not stop the loop; the exact refresh interval is an
// implementation detail, not an acceptance criterion (Issue #3699). logFn may be
// nil to discard fetch errors silently.
func (v *RevocationVerifier) RunPeriodicRefresh(ctx context.Context, httpClient *http.Client, manifestURL string, mode stewardtrust.TrustMode, interval time.Duration, logFn func(err error)) {
	everyInterval(ctx, interval, func() {
		if err := v.FetchAndVerify(ctx, httpClient, manifestURL, mode); err != nil && logFn != nil {
			logFn(err)
		}
	})
}

// everyInterval runs fn once immediately and then every interval until ctx ends.
func everyInterval(ctx context.Context, interval time.Duration, fn func()) {
	fn()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			fn()
		}
	}
}
