// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"time"

	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/ctxkeys"
	"github.com/cfgis/cfgms/pkg/logging"
	"github.com/cfgis/cfgms/pkg/session"
	business "github.com/cfgis/cfgms/pkg/storage/interfaces/business"
)

// signingCredentialValidityDays is the validity period for CSR-issued payload-signing
// certificates (Issue #3693). This credential is unrelated to mTLS transport auth
// (adminCertValidityDays in features/controller/initialization) so it carries its own
// constant rather than sharing one across packages.
const signingCredentialValidityDays = 365

// SigningCredentialRequest is the JSON body for POST /api/v1/signing-credential/request.
// Only the caller-generated public key crosses the wire — the private key never
// leaves the operator's machine (Issue #3693 AC).
type SigningCredentialRequest struct {
	PublicKeyPEM string `json:"public_key_pem"`
}

// SigningCredentialResponse is the JSON response from POST /api/v1/signing-credential/request.
type SigningCredentialResponse struct {
	CertificatePEM   string    `json:"certificate_pem"`
	CACertificatePEM string    `json:"ca_certificate_pem"`
	SerialNumber     string    `json:"serial_number"`
	ExpiresAt        time.Time `json:"expires_at"`
}

// handleRequestSigningCredential handles POST /api/v1/signing-credential/request.
//
// Issues a CSR-based payload-signing certificate (Issue #3693, consuming Issue #3692's
// cert.CA.SignClientCertificateRequest primitive): the caller generates an ECDSA P-256
// keypair locally and submits only the public key here. The CA never generates or sees
// a private key for this credential — cert.Certificate.PrivateKeyPEM is always empty
// for it.
//
// The issued certificate carries cert.PayloadSigningMarkerOID (via
// cert.SetPayloadSigningMarker) and cert.AccountBindingOID naming the owning account (via
// cert.SetAccountBinding), never cert.AdminMarkerOID. This is a distinct
// credential purpose from the mTLS admin transport bundle: it authenticates
// payload-signing (operatorpayload.Envelope, stories S5b/S8), never mTLS session
// auth, and must remain distinguishable from an ordinary admin bundle at verification
// time — reusing the admin marker here would erase that distinction.
//
// Gated by the "signing-credential:request" permission, registered by Issue #3687 at
// {Min: session.AssuranceStrong, RequireUserPresence: true} — enforced by the
// requirePermission middleware before this handler ever runs. The Assurance check
// below is defense-in-depth only, mirroring handleRotateSigningCert.
func (s *Server) handleRequestSigningCredential(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireActingPrincipal(w, r)
	if !ok {
		return
	}

	// Defense-in-depth: mirror the AssuranceStrong bar signing-credential:request
	// carries in permissionAssurance (Issue #3687). requirePermission skips checks
	// when rbacService is nil (RBAC-nil bypass); a payload-signing credential must
	// NEVER be mintable by a sub-Strong-assurance principal.
	if principal.Assurance < session.AssuranceStrong {
		s.writeErrorResponse(w, http.StatusForbidden, "Strong assurance required", "FORBIDDEN")
		return
	}

	// Issue #4334: the credential this endpoint mints is bound exclusively to the
	// caller's own identity (commonName/ClientID below come from principal, never
	// from the request) — there is no separate target resource whose tenant could
	// diverge. The check here is the fail-closed contract itself (Issue #4316): an
	// unset scope, or a scope that somehow disagrees with the authenticated
	// principal's own tenant, must be refused rather than silently treated as
	// self-consistent. signing-credential:request granting reachability does not by
	// itself prove a valid caller scope was established.
	scope, _ := r.Context().Value(ctxkeys.TenantScopeKey).(ctxkeys.TenantScope)
	if access := s.tenantAccessForScope(r.Context(), scope, principal.TenantID, "POST /api/v1/signing-credential/request"); access != tenantAuthAllowed {
		if !s.writeTenantCrossingIfNeeded(w, access, principal.TenantID) {
			s.writeErrorResponse(w, http.StatusForbidden, "Access to this identity is not permitted", "FORBIDDEN")
		}
		return
	}

	if s.certManager == nil {
		s.writeErrorResponse(w, http.StatusServiceUnavailable, "Certificate manager not available", "SERVICE_UNAVAILABLE")
		return
	}

	pubKey, ok := s.decodeSigningCredentialRequest(w, r)
	if !ok {
		return
	}

	commonName, ok := s.signingCredentialCommonName(r.Context(), w, principal)
	if !ok {
		return
	}

	issuedCert, err := s.issueSigningCredential(r.Context(), pubKey, commonName, principal.ID)
	if err != nil {
		s.logger.Error("Failed to issue payload-signing credential",
			"principal", logging.SanitizeLogValue(commonName),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to issue signing credential", "INTERNAL_ERROR")
		return
	}

	caPEM, err := s.certManager.GetCACertificate()
	if err != nil {
		s.logger.Error("Failed to load CA certificate for signing credential response",
			"principal", logging.SanitizeLogValue(commonName),
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusInternalServerError, "Failed to issue signing credential", "INTERNAL_ERROR")
		return
	}

	s.logger.Info("Issued payload-signing credential",
		"principal", logging.SanitizeLogValue(commonName),
		"serial", logging.SanitizeLogValue(issuedCert.SerialNumber))

	s.emitOperatorAudit(r, principal, auditTenantOrSystem(principal.TenantID), business.AuditEventSecurityEvent,
		"signing_credential_issued", "signing_credential", issuedCert.SerialNumber,
		business.AuditResultSuccess, business.AuditSeverityHigh,
		map[string]interface{}{"serial_number": issuedCert.SerialNumber})

	s.writeResponse(w, http.StatusCreated, SigningCredentialResponse{
		CertificatePEM:   string(issuedCert.CertificatePEM),
		CACertificatePEM: string(caPEM),
		SerialNumber:     issuedCert.SerialNumber,
		ExpiresAt:        issuedCert.ExpiresAt,
	})
}

// decodeSigningCredentialRequest reads the caller's public key from the request body, or writes the
// error response and returns false.
func (s *Server) decodeSigningCredentialRequest(w http.ResponseWriter, r *http.Request) (*ecdsa.PublicKey, bool) {
	var req SigningCredentialRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest, "Invalid JSON body", "INVALID_JSON")
		return nil, false
	}
	if req.PublicKeyPEM == "" {
		s.writeErrorResponse(w, http.StatusBadRequest, "public_key_pem is required", "MISSING_PUBLIC_KEY")
		return nil, false
	}

	pubKey, err := parseSigningCredentialPublicKey(req.PublicKeyPEM)
	if err != nil {
		s.writeErrorResponse(w, http.StatusBadRequest,
			"Invalid public key: only PEM-encoded ECDSA P-256 SubjectPublicKeyInfo is accepted", "INVALID_PUBLIC_KEY")
		return nil, false
	}
	return pubKey, true
}

// issueSigningCredential signs a payload-signing certificate for pubKey, bound to accountID, and
// records it so that every node of the cluster knows it.
func (s *Server) issueSigningCredential(ctx context.Context, pubKey *ecdsa.PublicKey, commonName, accountID string) (*cert.Certificate, error) {
	issued, err := s.certManager.SignClientCertificateRequest(pubKey, &cert.ClientCertConfig{
		CommonName:       commonName,
		Organization:     "CFGMS",
		ClientID:         accountID,
		ValidityDays:     signingCredentialValidityDays,
		TemplateModifier: payloadSigningTemplateModifier(accountID),
	})
	if err != nil {
		return nil, err
	}
	if err := s.recordIssuedSigningCertificate(ctx, issued); err != nil {
		return nil, err
	}
	return issued, nil
}

// signingCredentialCommonName resolves the display name for a payload-signing credential and
// refuses (writing the error response, returning false) a principal that cannot be issued one.
//
// Every payload-signing credential traces to an account: the account ID goes into the
// certificate (cert.SetAccountBinding), and verification compares it with the dispatching
// principal's account. A principal that is not account-bound has nothing to bind, so this
// is the handler's own fail-closed refusal of it, rather than issuing a credential every
// verifier would reject. The middleware already refuses an admin certificate with no bound
// account (ADMIN_CERT_UNBOUND) and an API key (assurance floor) before this handler runs.
// Checked before any certificate is signed, so a refusal leaves nothing in the certificate
// store.
//
// The certificate's identity is the authenticated principal's own identity, never a
// client-supplied field — a caller-chosen CommonName would let any principal holding this
// permission mint a signing credential impersonating someone else.
func (s *Server) signingCredentialCommonName(ctx context.Context, w http.ResponseWriter, principal *Principal) (string, bool) {
	if !principal.AccountBound || principal.ID == "" {
		s.writeErrorResponse(w, http.StatusForbidden,
			"A payload-signing credential can only be issued to an account-bound principal", "ACCOUNT_BINDING_REQUIRED")
		return "", false
	}
	if err := cert.ValidateAccountBindingID(principal.ID); err != nil {
		s.logger.Error("Refused to issue payload-signing credential: principal account ID cannot be bound",
			"error", logging.SanitizeLogValue(err.Error()))
		s.writeErrorResponse(w, http.StatusForbidden, "Authenticated identity required", "MISSING_IDENTITY")
		return "", false
	}
	commonName := principal.Name
	if commonName == "" {
		commonName = principal.ID
	}
	if s.refuseClusterNodeName(ctx, w, commonName) {
		return "", false
	}
	return commonName, true
}

// payloadSigningTemplateModifier stamps a payload-signing credential: the marker that makes it
// one, and the binding to the owning account's ID. The CommonName stays the display name; the
// account ID in the extension is what verifiers authorize against. accountID has been checked
// with cert.SetAccountBinding by the caller, so the binding cannot fail here.
func payloadSigningTemplateModifier(accountID string) func(*x509.Certificate) {
	return func(template *x509.Certificate) {
		cert.SetPayloadSigningMarker(template)
		// An error is impossible for an ID the caller already validated; had it occurred the
		// certificate would carry no binding and every verifier would reject it (fail closed).
		_ = cert.SetAccountBinding(template, accountID)
	}
}

// parseSigningCredentialPublicKey decodes a PEM-encoded PKIX SubjectPublicKeyInfo and
// verifies it is an ECDSA P-256 key — the only algorithm this endpoint accepts. P-256
// is fast to generate locally and scriptmodule.VerifyScriptSignature already supports
// verifying it via the ecdsa-sha256 algorithm (Issue #3693 AC).
func parseSigningCredentialPublicKey(pemStr string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in public_key_pem")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse PKIX public key: %w", err)
	}
	ecdsaPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("unsupported public key type %T: only ECDSA P-256 is accepted", pub)
	}
	if ecdsaPub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("unsupported ECDSA curve: only P-256 is accepted")
	}
	return ecdsaPub, nil
}
