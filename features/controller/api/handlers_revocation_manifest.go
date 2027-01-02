// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"time"

	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/features/controller/service"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// terminalStewardManifestStatuses are the ControllerService steward statuses that must
// never reach the manifest, mirroring the terminal set EnsureSteward already refuses to
// promote a durable record out of (controller_service.go, Issue #3403). A steward's mTLS certificate is
// never revoked or removed on decommission (handleDecommissionSteward tombstones the
// durable record and best-effort updates the in-memory Status of its own node, but issues
// no certManager.Revoke call and never deletes the registry entry), so a decommissioned
// device keeps a fully chain-valid client certificate indefinitely. Without this check,
// TenantForDevice's existence-only test would keep answering "known" for that
// certificate forever, handing a decommissioned steward the live WebAuthn operator
// roster for its former tenant on every subsequent request.
var terminalStewardManifestStatuses = map[string]struct{}{
	string(business.StewardStatusDeregistered): {},
	string(business.StewardStatusRevoked):      {},
	string(business.StewardStatusArchived):     {},
	string(business.StewardStatusDormant):      {},
}

// RevocationManifestKind identifies RevocationManifest's payload shape. It exists
// so a manifest can never be confused with a signed config/DNA payload — both are
// signed with the same PurposeSigning certificate, but only a revocation manifest
// carries this Kind (Issue #3691).
const RevocationManifestKind = "operator-cert-revocation"

// AuthorizedWebAuthnCredentialKind discriminates AuthorizedWebAuthnCredential from any
// future manifest entry type sitting alongside RevokedSerials — a Kind-discriminated
// sibling entry type (Issue #3697).
const AuthorizedWebAuthnCredentialKind = "webauthn-credential"

// AuthorizedX509SignerKind discriminates AuthorizedX509Signer from the other roster entry
// types sitting alongside RevokedSerials.
const AuthorizedX509SignerKind = "x509-signing-certificate"

// OperatorPayloadSignGrant is the permission ID whose presence in
// AuthorizedWebAuthnCredential.Grants authorizes the credential to sign an operator
// payload. It is the same string requirePermission("operator-payload", "sign") builds
// (buildPermissionID), so the roster's authority predicate and the signing ceremony's
// own route gate are decided by one value, not by two that could drift apart.
const OperatorPayloadSignGrant = "operator-payload:sign"

// OpenRiskyTableGrant is the permission to open a risky osquery table for a query set. In
// AuthorizedWebAuthnCredential.Grants it lets the credential sign such an opening, and
// nothing else: neither of the two grants stands in for the other.
const OpenRiskyTableGrant = "rbac:open-risky-table"

// AuthorizedWebAuthnCredential is a CA-signed roster entry (Issue #3697) naming one
// registered WebAuthn credential's COSE public key, keyed by credential ID, so a
// steward verifying a WebAuthn-signed operator payload can resolve the signer's public
// key from a source it independently trusts rather than an unsigned, live controller
// claim. CredentialID and PublicKey mirror WebAuthnCredential.ID/.PublicKey exactly.
//
// The entry carries the authority the owning account actually holds, because roster
// membership is not authorization: a passkey exists on an account so its owner can log
// in, which says nothing about whether that owner may execute a script as SYSTEM on a
// steward. TenantID/RootScope and Grants are the two predicates the steward re-checks
// against a manifest it has chain-verified for itself:
//
//   - Grants lists the permission IDs the owning account holds that are meaningful to a
//     verifying steward: OperatorPayloadSignGrant, OpenRiskyTableGrant or both. Only
//     OperatorPayloadSignGrant authorizes execution (a script, an action, a terminal or a
//     run), and only OpenRiskyTableGrant authorizes the opening of a risky osquery table.
//   - TenantID is the owning account's tenant path, and RootScope is true only for an
//     unscoped platform-administrator account (TenantID == "" by explicit grant). A
//     steward accepts an entry only when RootScope is set or its own tenant is the
//     entry's tenant or listed in the entry's CoveredTenantIDs — without this the roster's fleet-wide reach
//     would let a credential registered in one tenant authorize execution in another.
type AuthorizedWebAuthnCredential struct {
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

// AuthorizedX509Signer is a CA-signed roster entry naming one payload-signing certificate that
// its owning account may currently use to sign an operator payload. It is the X.509 sibling of
// AuthorizedWebAuthnCredential and carries the same authority predicates, for the same reason:
// a certificate that chains to the CA and carries the payload-signing marker proves who owns
// the key, not that its owner may still execute on this steward, nor in which tenant.
//
//   - Serial is the certificate's serial number in the decimal form x509.Certificate.SerialNumber
//     and the revocation list use. A steward accepts a signing certificate only when its serial
//     is listed here, so a certificate the roster has never enumerated authorizes nothing.
//   - AccountID is the owning account, read from the certificate's own account-binding
//     extension (cert.AccountBindingOID) at build time. The steward requires the certificate to
//     present the same ID, so an entry cannot be satisfied by a certificate naming another
//     account.
//   - TenantID, RootScope, Grants and CoveredTenantIDs are the owning account's current
//     authority, exactly as AuthorizedWebAuthnCredential defines them, and are applied the same
//     way: the steward accepts the entry only when it grants OperatorPayloadSignGrant and its
//     tenant (or root scope, or covered tenants) covers the steward's own tenant.
//
// The roster is built from current account authority, so disabling an account or removing its
// grant removes its entries from the next manifest.
type AuthorizedX509Signer struct {
	Kind             string   `json:"kind"`
	Serial           string   `json:"serial"`
	AccountID        string   `json:"account_id"`
	TenantID         string   `json:"tenant_id"`
	RootScope        bool     `json:"root_scope"`
	Grants           []string `json:"grants"`
	CoveredTenantIDs []string `json:"covered_tenant_ids,omitempty"`
}

// WebAuthnRelyingParty carries the controller's WebAuthn relying-party binding in the
// signed manifest (Issue #3697) so a steward can perform the W3C WebAuthn §7.2 checks
// that need it — rpIdHash against sha256(ID), and clientDataJSON.origin against Origins
// — for which it has no other trustworthy source. Both are copied verbatim from the
// configured webauthn.Config the signing ceremony itself runs under.
type WebAuthnRelyingParty struct {
	ID      string   `json:"id"`
	Origins []string `json:"origins"`
}

// RevocationManifest is the compact, signable set of currently revoked
// operator-certificate serials, plus (Issue #3697) the fleet-wide roster of authorized
// WebAuthn credential public keys. RevokedSerials is always sorted, and
// AuthorizedWebAuthnCredentials is always sorted by CredentialID, so the same
// underlying state serializes to identical bytes before signing.
//
// IssuedAt (Issue #3697) is the freshness anchor. Version counts revoked serials only,
// so it does not move when a credential leaves the roster — on its own it would make an
// older manifest listing a de-registered credential indistinguishable from the current
// one, and de-registering a compromised passkey would never take effect on any steward.
// IssuedAt advances on every issuance regardless of which part of the content changed,
// so a consumer can both bound a manifest's age and refuse one older than the newest it
// has already accepted.
type RevocationManifest struct {
	Kind                          string                         `json:"kind"`
	Version                       int64                          `json:"version"`
	IssuedAt                      time.Time                      `json:"issued_at"`
	RevokedSerials                []string                       `json:"revoked_serials"`
	AuthorizedWebAuthnCredentials []AuthorizedWebAuthnCredential `json:"authorized_webauthn_credentials,omitempty"`
	WebAuthnRelyingParty          *WebAuthnRelyingParty          `json:"webauthn_relying_party,omitempty"`
	// AuthorizedX509Signers is the roster of payload-signing certificates whose owners may
	// currently sign an operator payload, sorted by Serial. It is a separate field from the
	// WebAuthn roster so each credential type keeps its own entry shape; a steward looks a
	// certificate up here only after chain-verifying the manifest itself.
	AuthorizedX509Signers []AuthorizedX509Signer `json:"authorized_x509_signers,omitempty"`
}

// SignedRevocationManifest is the JSON body served by
// GET /api/v1/certificates/revocation-manifest.
//
// SignerCertificatePEM (Issue #3697) is the PurposeSigning certificate Signature was
// produced with — added so a caller with no other side channel to the controller's
// current signing certificate (e.g. a steward verifying a WebAuthn-signed operator
// payload embedded in an inline command, features/steward/commands) can independently
// chain-verify it against its own trusted CA roots before trusting Signature. This is a
// response-shape addition only: the signing mechanism itself (same PurposeSigning cert,
// same signature.NewSigner construction) is unchanged.
type SignedRevocationManifest struct {
	Manifest             RevocationManifest         `json:"manifest"`
	Signature            *signature.ConfigSignature `json:"signature"`
	SignerCertificatePEM string                     `json:"signer_certificate_pem"`
}

// buildRevocationManifest reads the current revocation state from certMgr and
// builds the deterministic manifest to sign. Version is the count of revoked
// serials: Manager.Revoke only ever adds an entry (there is no un-revoke
// primitive), so this count strictly increases with every new revocation and
// never regresses. IssuedAt is stamped here, at second resolution, so it is
// identical in the signed bytes and in the served response.
func buildRevocationManifest(certMgr *cert.Manager) (*RevocationManifest, error) {
	entries, err := certMgr.ListRevoked()
	if err != nil {
		return nil, fmt.Errorf("list revoked certificates: %w", err)
	}

	serials := make([]string, 0, len(entries))
	for _, e := range entries {
		serials = append(serials, e.Serial)
	}
	sort.Strings(serials)

	return &RevocationManifest{
		Kind:           RevocationManifestKind,
		Version:        int64(len(serials)),
		IssuedAt:       time.Now().UTC().Truncate(time.Second),
		RevokedSerials: serials,
	}, nil
}

// signRevocationManifest signs manifest with the controller's current
// PurposeSigning certificate, reusing the same signature.NewSigner construction
// pattern used for config/DNA signing (features/controller/service/signing_rotation.go).
func signRevocationManifest(certMgr *cert.Manager, manifest *RevocationManifest) (*signature.ConfigSignature, error) {
	signingCert, err := certMgr.GetCurrentCertForPurpose(cert.PurposeSigning)
	if err != nil {
		return nil, fmt.Errorf("get signing certificate: %w", err)
	}

	signer, err := signature.NewSigner(&signature.SignerConfig{
		CertificatePEM: signingCert.CertificatePEM,
		PrivateKeyPEM:  signingCert.PrivateKeyPEM,
	})
	if err != nil {
		return nil, fmt.Errorf("construct signer: %w", err)
	}

	data, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("marshal manifest: %w", err)
	}

	sig, err := signer.Sign(data)
	if err != nil {
		return nil, fmt.Errorf("sign manifest: %w", err)
	}
	return sig, nil
}

// accountHoldsOperatorPayloadSigning reports whether acct's own authority allows it to
// sign an operator payload, deciding roster membership the same way requirePermission
// decides the signing route (middleware.go hasPermission): a root-scope account is a
// platform administrator holding every permission, and any other account holds exactly
// the permissions configured on it. A disabled account holds none — Disabled is a login
// gate that leaves credentials and role assignments in place (Issue #3126), so the
// credentials of a disabled account are still enumerable here and must be excluded
// explicitly rather than assumed gone.
func accountHoldsOperatorPayloadSigning(acct *account) bool {
	return acct != nil && !acct.Disabled &&
		(acct.RootScope || slices.Contains(acct.Permissions, OperatorPayloadSignGrant))
}

// accountOpensTables reports whether acct may open a risky osquery table for any tenant at
// all. Only a person opens one: an account that may hold a software authenticator is an
// agent account and does not, in any tenant and at root scope, whatever permissions it
// has. Any other account is decided as accountHoldsOperatorPayloadSigning decides.
func accountOpensTables(acct *account) bool {
	return acct != nil && !acct.Disabled && !acct.AllowSoftwareAuthenticator &&
		(acct.RootScope || slices.Contains(acct.Permissions, OpenRiskyTableGrant))
}

// rosterGrants returns the grants of acct that a steward verifies.
func rosterGrants(acct *account) []string {
	var grants []string
	if accountHoldsOperatorPayloadSigning(acct) {
		grants = append(grants, OperatorPayloadSignGrant)
	}
	if accountOpensTables(acct) {
		grants = append(grants, OpenRiskyTableGrant)
	}
	return grants
}

// accountHoldsTableOpening reports whether acct may open a risky osquery table for a query
// set of tenantID right now (accountOpensTables). As in accountHoldsWorkflowPublish, a
// root-scope account may do so in any tenant and every other account inside its own
// tenant's subtree.
func (s *Server) accountHoldsTableOpening(ctx context.Context, acct *account, tenantID string) bool {
	if tenantID == "" || !accountOpensTables(acct) {
		return false
	}
	return acct.RootScope || s.tenantSubtreeContains(ctx, acct.TenantID, tenantID)
}

// buildAuthorizedWebAuthnCredentials flattens the WebAuthn credentials of every account
// that holds at least one grant a steward verifies (rosterGrants) into CA-signed manifest
// entries keyed by credential ID (Issue #3697), so a steward can resolve a WebAuthn
// credential's public key from a source it independently trusts instead of an unsigned,
// live controller claim.
//
// The roster is an allow-list, so it is built from the accounts' authority, not from the
// mere existence of a passkey: rosterGrants gives disabled and zero-privilege accounts
// nothing, and each surviving entry carries the owning account's tenant and exactly the
// grants it holds, so the steward can re-check both against a manifest it verified
// itself. Enumeration is still fleet-wide — a manifest cannot be tenant-scoped without
// making Version incomparable across callers, and the endpoint is closed to
// tenant-scoped callers for that reason (handleGetRevocationManifest) — but a fleet-wide
// allow-list is only safe because each entry states the tenant it is valid for.
//
// Entries are sorted by CredentialID so the manifest serializes to identical bytes
// regardless of account enumeration order. A nil secretStore (e.g. some test servers)
// yields an empty roster, not an error — a manifest with no WebAuthn credentials is a
// valid, signable state.
func (s *Server) buildAuthorizedWebAuthnCredentials(ctx context.Context) ([]AuthorizedWebAuthnCredential, error) {
	accounts, err := s.accountsThat(ctx, func(acct *account) bool { return len(rosterGrants(acct)) > 0 })
	if err != nil {
		return nil, err
	}

	var entries []AuthorizedWebAuthnCredential
	coveredByTenant := map[string][]string{}
	for _, acct := range accounts {
		entries = append(entries, s.webAuthnRosterEntries(ctx, acct, coveredByTenant)...)
	}
	sortWebAuthnRoster(entries)
	return entries, nil
}

// webAuthnRosterEntries returns the roster entry of each passkey of stored, and none for an
// account without a grant that a steward verifies or for nil. coveredByTenant is the cache
// of signedCoveredTenantIDs for one roster.
func (s *Server) webAuthnRosterEntries(ctx context.Context, stored *account, coveredByTenant map[string][]string) []AuthorizedWebAuthnCredential {
	grants := rosterGrants(stored)
	if len(grants) == 0 {
		return nil
	}
	// A software credential the policy no longer permits is absent from the roster
	// (Issue #6143); the stored credential is untouched.
	acct, _ := s.permittedAccountView(ctx, stored)
	covered := s.signedCoveredTenantIDs(ctx, acct, coveredByTenant)
	var entries []AuthorizedWebAuthnCredential
	for _, credential := range acct.Credentials {
		entries = append(entries, AuthorizedWebAuthnCredential{
			Kind:             AuthorizedWebAuthnCredentialKind,
			CredentialID:     credential.ID,
			PublicKey:        credential.PublicKey,
			TenantID:         acct.TenantID,
			RootScope:        acct.RootScope,
			Grants:           grants,
			CoveredTenantIDs: covered,
		})
	}
	return entries
}

// sortWebAuthnRoster sorts a roster by credential ID, the order in which it is signed.
func sortWebAuthnRoster(entries []AuthorizedWebAuthnCredential) {
	slices.SortFunc(entries, func(a, b AuthorizedWebAuthnCredential) int { return bytes.Compare(a.CredentialID, b.CredentialID) })
}

// accountsThat lists every account that holds reports true for; both roster builders
// enumerate with it. A nil secretStore (e.g. some test servers) yields none, not an error.
func (s *Server) accountsThat(ctx context.Context, holds func(*account) bool) ([]*account, error) {
	if s.secretStore == nil {
		return nil, nil
	}
	metas, err := s.secretStore.ListSecrets(ctx, &secretsif.SecretFilter{
		Metadata: map[string]string{secretsif.MetadataKeySecretType: accountSecretType},
	})
	if err != nil {
		return nil, fmt.Errorf("list accounts: %w", err)
	}
	var accounts []*account
	for _, meta := range metas {
		username := meta.Metadata["username"]
		if username == "" {
			continue
		}
		acct, err := s.getAccount(ctx, username)
		if err != nil || acct == nil {
			continue
		}
		if !holds(acct) {
			continue
		}
		accounts = append(accounts, acct)
	}
	return accounts, nil
}

// buildAuthorizedX509Signers flattens the live payload-signing certificates of every account
// that actually holds operator-payload signing authority into CA-signed roster entries, the
// X.509 counterpart of buildAuthorizedWebAuthnCredentials. Like that roster it is built from
// account authority, not from the existence of a certificate: a disabled or zero-privilege
// account contributes nothing, and each entry states the owner's tenant and grant for the
// steward to re-check.
//
// A certificate is listed only when it is unexpired, carries the payload-signing marker and
// names the owning account in its own account-binding extension; a certificate with no
// binding (issued before the extension existed) is never listed, matching the verifiers that
// refuse it. The certificates come from the cluster-wide records (signingCertificatesOf), so
// every node builds the same roster whichever node issued a certificate. A nil certManager or secretStore yields an empty roster, which is a valid,
// signable state. Entries are sorted by Serial so the manifest serializes to identical bytes
// regardless of enumeration order.
func (s *Server) buildAuthorizedX509Signers(ctx context.Context) ([]AuthorizedX509Signer, error) {
	if s.certManager == nil {
		return nil, nil
	}
	accounts, err := s.accountsThat(ctx, accountHoldsOperatorPayloadSigning)
	if err != nil {
		return nil, err
	}
	if len(accounts) == 0 {
		return nil, nil
	}
	byOwner := make(map[string]*account, len(accounts))
	for _, acct := range accounts {
		byOwner[acct.ID] = acct
	}

	candidates, err := s.signingCertificatesOf(ctx, byOwner)
	if err != nil {
		return nil, err
	}

	var entries []AuthorizedX509Signer
	coveredByTenant := map[string][]string{}
	for _, candidate := range candidates {
		acct := byOwner[candidate.ClientID]
		parsed := boundSigningCertificate(candidate, acct)
		if parsed == nil {
			continue
		}
		entries = append(entries, AuthorizedX509Signer{
			Kind:             AuthorizedX509SignerKind,
			Serial:           parsed.SerialNumber.String(),
			AccountID:        acct.ID,
			TenantID:         acct.TenantID,
			RootScope:        acct.RootScope,
			Grants:           []string{OperatorPayloadSignGrant},
			CoveredTenantIDs: s.signedCoveredTenantIDs(ctx, acct, coveredByTenant),
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Serial < entries[j].Serial })
	return entries, nil
}

// signingCertificatesOf returns the certificates that may belong on the roster: every recorded
// payload-signing certificate, whichever node issued it, and the unexpired certificates in this
// node's certificate directory that are issued to an account in byOwner and have no record.
func (s *Server) signingCertificatesOf(ctx context.Context, byOwner map[string]*account) ([]*cert.Certificate, error) {
	candidates, err := s.signingCertificateRecords(ctx)
	if err != nil {
		return nil, err
	}
	local, err := s.unrecordedLocalCertificates(candidates)
	if err != nil {
		return nil, err
	}
	for _, info := range local {
		if byOwner[info.ClientID] == nil || !info.IsValid {
			continue
		}
		if stored, err := s.certManager.GetCertificate(info.SerialNumber); err == nil && stored != nil {
			candidates = append(candidates, stored)
		}
	}
	return candidates, nil
}

// boundSigningCertificate returns the parsed certificate for candidate when it is a live
// payload-signing certificate whose account-binding extension names acct, and nil otherwise
// (no owning account, expired, unreadable, not a payload-signing certificate, or bound to a
// different account or to none).
func boundSigningCertificate(candidate *cert.Certificate, acct *account) *x509.Certificate {
	if acct == nil || !candidate.IsValid {
		return nil
	}
	parsed, err := cert.ParseCertificateFromPEM(candidate.CertificatePEM)
	if err != nil || !cert.HasPayloadSigningMarker(parsed) {
		return nil
	}
	if bound, ok := cert.AccountBindingFromCertificate(parsed); !ok || bound != acct.ID {
		return nil
	}
	return parsed
}

// signedCoveredTenantIDs returns the sorted descendant tenant IDs a roster entry for
// acct carries in CoveredTenantIDs. A root-scope or tenant-less account covers no
// listed tenant (a root-scope entry already covers the fleet), and a failed walk
// yields none, so the entry then covers its own tenant only (fail closed). Results
// are memoised in cache per build because accounts commonly share a tenant.
func (s *Server) signedCoveredTenantIDs(ctx context.Context, acct *account, cache map[string][]string) []string {
	if acct.RootScope || acct.TenantID == "" {
		return nil
	}
	if ids, ok := cache[acct.TenantID]; ok {
		return ids
	}
	ids := s.tenantDescendantIDs(ctx, acct.TenantID)
	sort.Strings(ids)
	cache[acct.TenantID] = ids
	return ids
}

// webAuthnRelyingPartyBinding returns the configured relying-party ID and origins for
// the manifest, or nil when WebAuthn is not configured on this controller. Nil is the
// correct state rather than an error: with no relying party there can be no assertion to
// verify, and a steward that finds a roster entry without this binding refuses the
// assertion instead of guessing which origin to expect.
func (s *Server) webAuthnRelyingPartyBinding() *WebAuthnRelyingParty {
	wa := s.getWebAuthn()
	if wa == nil || wa.Config == nil || wa.Config.RPID == "" || len(wa.Config.RPOrigins) == 0 {
		return nil
	}
	origins := make([]string, len(wa.Config.RPOrigins))
	copy(origins, wa.Config.RPOrigins)
	sort.Strings(origins)
	return &WebAuthnRelyingParty{ID: wa.Config.RPID, Origins: origins}
}

// handleGetRevocationManifest handles GET /api/v1/certificates/revocation-manifest.
// It exports the existing Manager.Revoke/ListRevoked revocation state as a signed,
// read-only manifest for a later story's steward-side consumer (Issue #3691). This
// adds no new mutation surface: revocation itself remains gated behind
// certificate:revoke at AssuranceStrong; this endpoint only reads and signs
// already-recorded revocation state, gated at certificate:list.
//
// Unscoped principals only. The manifest is fleet-wide by construction — a steward
// verifying it must see EVERY revoked serial, and Version is the fleet-wide revoked
// count, so a per-tenant subset would be a validly signed manifest that silently
// omits revocations and whose Version is not comparable across callers. Because the
// payload cannot be tenant-scoped without breaking what it is for, the endpoint is
// closed to tenant-scoped callers instead: a scoped operator holding certificate:list
// gets 403, not other tenants' serials. The scoped-visibility path for certificate
// data remains handleListCertificates/handleGetCertificate, which filter per tenant
// subtree (filterCertsByTenantScope). Note the revocation store is not limited to
// operator certs despite RevocationManifestKind — handleRevokeCertificate writes
// steward-cert serials into the same store, so serving it unfiltered to a scoped
// caller would disclose other tenants' steward certificates.
//
// Crossing classification (Issue #4716): an unrestricted root caller, including a
// boundary-subject root operator, is served this manifest with no crossing. It is
// a signed, fleet-wide platform trust artifact that lists revoked serials with no
// tenant attribution, not a client tenant's business data, so it is deliberately
// outside the ADR-025 read crossing that the account, certificate and token reads
// require. Growing the always-visible set beyond ADR-025 Decision 4 is a founder
// decision; this classification is recorded here for the product owner to confirm.
func (s *Server) handleGetRevocationManifest(w http.ResponseWriter, r *http.Request) {
	// Authorization before resource state: a scoped caller learns nothing about
	// controller configuration from this endpoint.
	callerTenant := callerTenantFilter(r.Context())
	if callerTenant != "" { //architecture:allow-root-scope -- read of the revocation manifest; root receives the fleet-wide manifest
		s.logger.Warn("Denied tenant-scoped access to fleet-wide revocation manifest",
			"caller_tenant", logging.SanitizeLogValue(callerTenant))
		s.writeErrorResponse(w, http.StatusForbidden,
			"Revocation manifest is available to unscoped administrators only", "FORBIDDEN")
		return
	}

	if s.certManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Certificate manager not available", "SERVICE_UNAVAILABLE")
		return
	}

	manifest, err := buildRevocationManifest(s.certManager)
	if err != nil {
		s.logger.Error("Failed to build revocation manifest", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to build revocation manifest", "INTERNAL_ERROR")
		return
	}

	webauthnCreds, err := s.buildAuthorizedWebAuthnCredentials(r.Context())
	if err != nil {
		s.logger.Error("Failed to build authorized WebAuthn credentials", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to build revocation manifest", "INTERNAL_ERROR")
		return
	}
	manifest.AuthorizedWebAuthnCredentials = webauthnCreds
	manifest.WebAuthnRelyingParty = s.webAuthnRelyingPartyBinding()
	x509Signers, err := s.buildAuthorizedX509Signers(r.Context())
	if err != nil {
		s.logger.Error("Failed to build authorized X.509 signers", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to build revocation manifest", "INTERNAL_ERROR")
		return
	}
	manifest.AuthorizedX509Signers = x509Signers

	sig, err := signRevocationManifest(s.certManager, manifest)
	if err != nil {
		s.logger.Error("Failed to sign revocation manifest", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to sign revocation manifest", "INTERNAL_ERROR")
		return
	}

	// Issue #3697: fetched a second time (cheap in-memory store lookup, not the
	// signing path) solely to embed the PEM a caller with no other side channel to the
	// current signing certificate needs to independently chain-verify Signature.
	signingCert, err := s.certManager.GetCurrentCertForPurpose(cert.PurposeSigning)
	if err != nil {
		s.logger.Error("Failed to load signing certificate for manifest response", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to sign revocation manifest", "INTERNAL_ERROR")
		return
	}

	s.writeSuccessResponse(w, SignedRevocationManifest{
		Manifest:             *manifest,
		Signature:            sig,
		SignerCertificatePEM: string(signingCert.CertificatePEM),
	})
}

// errNotRegisteredSteward says that a request carries no certificate of a registered,
// non-terminal steward, or a revoked one.
var errNotRegisteredSteward = errors.New("no certificate of a registered steward")

// stewardTenantFromPeerCertificate resolves the tenant path of the steward whose mTLS
// certificate authenticated this request (handleGetStewardRevocationManifest), the
// non-admin counterpart to extractAdminPrincipal. By the time this runs, the TLS layer
// (VerifyClientCertIfGiven + ClientCAs, server.go) has already chain-verified
// r.TLS.PeerCertificates[0] against the controller's own CA — but chain trust alone is
// not identity: an admin certificate, or a steward certificate for a different,
// unregistered or decommissioned device, would also chain-verify. Three additional bars
// are applied here.
//
// First, the presented certificate must not be REVOKED. The TLS handshake cannot decide
// this — VerifyClientCertIfGiven checks the chain only and CFGMS publishes no CRL or OCSP
// responder, so the controller's own revocation store is the sole authority, and it is
// consulted per request exactly as every other certificate-authenticated path in this
// package does (extractAdminPrincipal for admin mTLS, hardened fail-closed by Issue
// #3852; verifyOperatorSigningCertificate for operator certs). This gate is what makes
// revoking a stolen steward key actually stop that key: without it a revoked certificate
// would keep collecting its tenant subtree's operator WebAuthn roster and the fleet
// revocation list on every poll, indefinitely — the stolen-steward-key scenario this
// endpoint exists to mitigate. The terminal-status check below does not cover it:
// handleRevokeCertificate records the serial in the revocation store and never writes
// StewardStatusRevoked to the steward registry record. A revocation-store read error
// fails closed (deny), never falls through as "not revoked", matching Manager.IsRevoked's
// documented contract.
//
// Second, the certificate's CommonName must resolve to a known device — the same
// "known identity, not just a valid chain" bar pkg/transport/quic.PeerStewardID applies
// on the gRPC control plane (registeredStewardTenant). The durable steward store and the
// node's live registry are both asked, so this check accepts a steward that registered
// through a peer node of a controller cluster on every node (Issue #6806). A durable
// record that cannot be read is refused, and so is one with no tenant when the node has
// no entry. Third, that device's fleet status (service.FleetStatus, or the
// status of the durable record when the node has no entry) must not be one of the
// terminal states (terminalStewardManifestStatuses). The status check is required because
// decommissioning a steward never revokes its mTLS certificate or removes its registry
// entry (see terminalStewardManifestStatuses), so certificate validity and chain trust
// alone would keep a decommissioned device "known" forever. A revoked certificate, an
// unknown CommonName, or a known one in a terminal status is refused even though its
// certificate chain is genuine — none of those has any legitimate call to see any part
// of this manifest.
//
// The error is errNotRegisteredSteward for a caller that is none, and another error when
// the controller could not tell. Every caller refuses the request on both.
func (s *Server) stewardTenantFromPeerCertificate(r *http.Request) (tenantID string, err error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", errNotRegisteredSteward
	}
	peerCert := r.TLS.PeerCertificates[0]
	stewardID := peerCert.Subject.CommonName
	if stewardID == "" {
		return "", errNotRegisteredSteward
	}
	if s.controllerService == nil {
		return "", errors.New("controller service not available")
	}
	// The CommonName of an operator certificate is an account name, never a steward ID.
	if cert.HasAdminMarker(peerCert) || cert.HasPayloadSigningMarker(peerCert) {
		return "", errNotRegisteredSteward
	}
	// certManager may be nil in deployments that have not initialised certificate
	// management; the caller refuses such a request with 503 before serving anything,
	// so there is no path where a revocation check is skipped and a manifest is served.
	if s.certManager != nil {
		serial := peerCert.SerialNumber.String()
		revoked, err := s.certManager.IsRevoked(serial)
		if err != nil {
			s.logger.Error("Steward certificate revocation check failed; failing closed",
				"cert_serial", logging.SanitizeLogValue(serial),
				"steward_id", logging.SanitizeLogValue(stewardID),
				"error", logging.SanitizeLogValue(err.Error()))
			return "", fmt.Errorf("check certificate revocation: %w", err)
		}
		if revoked {
			s.logger.Warn("Refused request from a revoked steward certificate",
				"cert_serial", logging.SanitizeLogValue(serial),
				"steward_id", logging.SanitizeLogValue(stewardID))
			return "", errNotRegisteredSteward
		}
	}
	return s.registeredStewardTenant(r.Context(), stewardID)
}

// registeredStewardTenant is the identity step of stewardTenantFromPeerCertificate: it
// returns the tenant of a registered, non-terminal steward. The durable record is read
// first, and a record that cannot be read refuses the steward, whatever the node's live
// registry holds: the record is where a status that another node set is found. For a
// steward in the live registry the fleet status decides (service.FleetStatus), with the
// entry's own status when there is no store or no record. A steward that registered or is
// connected through a peer node of a controller cluster is not in this node's live
// registry; its record alone decides, the same fallback stewardOwnerTenant uses (Issue
// #6806). Without a record, or with one that names no tenant, that steward is refused.
func (s *Server) registeredStewardTenant(ctx context.Context, stewardID string) (string, error) {
	rec, err := s.readStewardRecord(ctx, stewardID)
	if err != nil {
		return "", fmt.Errorf("read steward record: %w", err)
	}
	var tenantID, status string
	if info, known := s.controllerService.GetStewardInfo(stewardID); known {
		tenantID, status = info.TenantID, service.FleetStatus(info.Status, info.LastContact, rec)
	} else if rec != nil && rec.TenantID != "" {
		tenantID, status = rec.TenantID, string(rec.Status)
	} else {
		return "", errNotRegisteredSteward
	}
	if _, terminal := terminalStewardManifestStatuses[status]; terminal {
		return "", errNotRegisteredSteward
	}
	return tenantID, nil
}

// filterWebAuthnCredentialsForSteward narrows creds to the entries a requesting steward
// in stewardTenant is allowed to see (Issue #4400). This mirrors, byte for byte, the
// rule the steward itself applies once it has independently verified the manifest
// (commands.entryAuthorizedForTenant) and that
// docs/architecture/steward-operating-model.md documents; applying it server-side here
// means a compromised steward never receives another tenant's operator credentials in
// the first place.
//
// The rule is fail-closed on every unset tenant, deliberately: an entry with
// TenantID == "" and RootScope == false can still come from an account record written
// before Issue #4665 (handleCreateAccount then accepted root_scope:false with no
// tenant_id; it now assigns the caller's own tenant), and treating that
// unset tenant as "unrestricted" — which is what the general-purpose
// Server.isWithinTenantScope("") does for an *mTLS admin caller* — would disclose that entry's
// credential ID, public key and existence to every steward in the fleet. The unset
// state here is a roster entry with no declared authority, not an unrestricted caller,
// so it authorizes nothing. This is the same fail-closed direction isAuthorizedForTenant
// (middleware.go, Issue #4316) takes for the request-scoped three-state TenantScope.
//
// RevokedSerials is deliberately never filtered this way — see
// handleGetStewardRevocationManifest's doc comment for why a narrower WebAuthn roster
// is safe where a narrower revocation list would not be.
func (s *Server) filterWebAuthnCredentialsForSteward(ctx context.Context, creds []AuthorizedWebAuthnCredential, stewardTenant string) []AuthorizedWebAuthnCredential {
	if len(creds) == 0 {
		return creds
	}
	filtered := make([]AuthorizedWebAuthnCredential, 0, len(creds))
	for _, credential := range creds {
		if s.webauthnCredentialAuthorizedForSteward(ctx, credential, stewardTenant) {
			filtered = append(filtered, credential)
		}
	}
	return filtered
}

// webauthnCredentialAuthorizedForSteward reports whether credential's owning tenant
// covers a steward at stewardTenant. A root-scope entry is a fleet-wide platform
// administrator and covers every steward, but only when it carries no tenant path —
// a root-scope entry that also names a tenant is self-contradictory and authorizes
// nothing. Any other entry covers only its own tenant path and that path's
// descendants, and an entry or steward with no tenant path at all covers nothing.
//
// Kept identical to the steward-side entryAuthorizedForTenant
// (features/steward/commands/webauthn_credential_verifier.go): the steward re-checks
// this after verifying the manifest signature, and a server filter that admitted more
// than the steward accepts would be a disclosure with no corresponding capability.
func (s *Server) webauthnCredentialAuthorizedForSteward(ctx context.Context, credential AuthorizedWebAuthnCredential, stewardTenant string) bool {
	return s.rosterEntryCoversSteward(ctx, credential.RootScope, credential.TenantID, stewardTenant)
}

// filterX509SignersForSteward narrows signers to the entries whose owning tenant covers a
// steward at stewardTenant — the same rule and the same reason as
// filterWebAuthnCredentialsForSteward: a steward is never sent another tenant's operator
// signers, and the steward re-applies the rule to the manifest it verified itself.
func (s *Server) filterX509SignersForSteward(ctx context.Context, signers []AuthorizedX509Signer, stewardTenant string) []AuthorizedX509Signer {
	if len(signers) == 0 {
		return signers
	}
	filtered := make([]AuthorizedX509Signer, 0, len(signers))
	for _, signer := range signers {
		if s.rosterEntryCoversSteward(ctx, signer.RootScope, signer.TenantID, stewardTenant) {
			filtered = append(filtered, signer)
		}
	}
	return filtered
}

// rosterEntryCoversSteward is the tenant rule shared by every roster entry type: whether an
// entry owned by tenantID (or by a root-scope account) covers a steward at stewardTenant.
func (s *Server) rosterEntryCoversSteward(ctx context.Context, rootScope bool, tenantID, stewardTenant string) bool {
	if rootScope {
		return tenantID == ""
	}
	if tenantID == "" || stewardTenant == "" {
		return false
	}
	return s.isWithinTenantScope(ctx, tenantID, stewardTenant) //architecture:allow-root-scope -- compares a roster entry with a steward, not a caller
}

// handleGetStewardRevocationManifest handles GET /api/v1/public/steward-revocation-manifest
// (Issue #4400). Registered on the base router (server.go), like the public
// steward-binary download, because a steward's mTLS certificate carries no CFGMS admin
// marker and therefore produces no principal via extractAdminPrincipal/
// authenticationMiddleware — the fleet-wide GET /api/v1/certificates/revocation-manifest
// above is simply unreachable by a steward. Authorization here is the steward's own
// peer certificate, resolved to a registered device by stewardTenantFromPeerCertificate;
// certificate:list is never widened to steward principals, and stewards are never
// issued the admin marker.
//
// The response is filtered per steward, unlike the fleet-wide admin manifest:
//   - RevokedSerials is served in full. Serials are opaque and non-identifying, and a
//     steward's RevocationVerifier only ever unions RevokedSerials into what it already
//     believed revoked (never replaces it), so a narrower list could only reduce
//     coverage — the opposite of what a per-steward-filtered response must do here.
//   - AuthorizedWebAuthnCredentials is narrowed to operators whose tenant scope covers
//     this steward's tenant path (filterWebAuthnCredentialsForSteward) — the fleet
//     admin inventory a steward, which the threat model treats as a host that may be
//     compromised, has no legitimate need to see beyond its own chain of tenants.
//   - WebAuthnRelyingParty is served unchanged; rp_id and origins are not sensitive.
//
// Each response is signed fresh with the controller's current PurposeSigning
// certificate (signRevocationManifest) rather than reusing a previously-signed
// fleet-wide manifest, because the filtered content differs per caller — an unsigned or
// re-signed-by-a-relay payload would defeat the steward's own chain verification
// (operatorroster.RevocationVerifier.VerifyManifest, strict mode).
func (s *Server) handleGetStewardRevocationManifest(w http.ResponseWriter, r *http.Request) {
	stewardTenant, err := s.stewardTenantFromPeerCertificate(r)
	if err != nil {
		s.writeErrorResponse(w, http.StatusForbidden,
			"A registered steward mTLS certificate is required", "FORBIDDEN")
		return
	}

	if s.certManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Certificate manager not available", "SERVICE_UNAVAILABLE")
		return
	}

	manifest, err := buildRevocationManifest(s.certManager)
	if err != nil {
		s.logger.Error("Failed to build steward revocation manifest", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to build revocation manifest", "INTERNAL_ERROR")
		return
	}

	webauthnCreds, err := s.buildAuthorizedWebAuthnCredentials(r.Context())
	if err != nil {
		s.logger.Error("Failed to build authorized WebAuthn credentials", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to build revocation manifest", "INTERNAL_ERROR")
		return
	}
	manifest.AuthorizedWebAuthnCredentials = s.filterWebAuthnCredentialsForSteward(r.Context(), webauthnCreds, stewardTenant)
	manifest.WebAuthnRelyingParty = s.webAuthnRelyingPartyBinding()
	x509Signers, err := s.buildAuthorizedX509Signers(r.Context())
	if err != nil {
		s.logger.Error("Failed to build authorized X.509 signers", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to build revocation manifest", "INTERNAL_ERROR")
		return
	}
	manifest.AuthorizedX509Signers = s.filterX509SignersForSteward(r.Context(), x509Signers, stewardTenant)

	sig, err := signRevocationManifest(s.certManager, manifest)
	if err != nil {
		s.logger.Error("Failed to sign steward revocation manifest", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to sign revocation manifest", "INTERNAL_ERROR")
		return
	}

	// Issue #3697: fetched a second time (cheap in-memory store lookup, not the signing
	// path) solely to embed the PEM a caller with no other side channel to the current
	// signing certificate needs to independently chain-verify Signature.
	signingCert, err := s.certManager.GetCurrentCertForPurpose(cert.PurposeSigning)
	if err != nil {
		s.logger.Error("Failed to load signing certificate for steward manifest response", "error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to sign revocation manifest", "INTERNAL_ERROR")
		return
	}

	// Written raw, not via writeSuccessResponse's {"data": ...} envelope: the consumer
	// is operatorroster.FetchAndVerify (features/steward/operatorroster/revocation.go),
	// which unmarshals the response body directly as signedRevocationManifest — the
	// same un-enveloped, steward-consumed wire-contract pattern used by the
	// registration and registration-status endpoints (handlers_registration.go), not
	// the admin-API envelope convention the fleet-wide manifest above uses.
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(SignedRevocationManifest{
		Manifest:             *manifest,
		Signature:            sig,
		SignerCertificatePEM: string(signingCert.CertificatePEM),
	}); err != nil {
		s.logger.Error("Failed to encode steward revocation manifest response", "error", logging.SanitizeLogValue(err.Error()))
	}
}
