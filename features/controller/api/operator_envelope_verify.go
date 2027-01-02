// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	scriptmodule "github.com/cfgis/cfgms/features/modules/stdlib/script"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

// OperatorX509Proof is the X.509 credential block of an operator-signed envelope: the
// signature over operatorpayload.CanonicalBytes and the signing certificate (PEM).
type OperatorX509Proof struct {
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
	PublicKey string `json:"public_key"`
}

// OperatorWebAuthnProof is the WebAuthn credential block of an operator-signed envelope:
// the raw assertion fields handleOperatorPayloadSignFinish returns.
type OperatorWebAuthnProof struct {
	AuthenticatorData []byte `json:"authenticator_data"`
	ClientDataJSON    []byte `json:"client_data_json"`
	Signature         []byte `json:"signature"`
	CredentialID      []byte `json:"credential_id"`
}

// OperatorProof carries exactly one credential block. The envelope is verified under
// whichever is present; presenting both, or neither, is refused so the credential the
// controller verified is unambiguously the one forwarded to the steward.
type OperatorProof struct {
	X509     *OperatorX509Proof     `json:"x509,omitempty"`
	WebAuthn *OperatorWebAuthnProof `json:"webauthn,omitempty"`
}

// verifyOperatorActionEnvelope is the one controller-side verification entry point for
// an operator-signed steward-action envelope, under either credential type. It returns
// the identifier of the credential that authorized the envelope: the signing
// certificate's serial for X.509, the hex-encoded credential ID for WebAuthn (the form the
// sign ceremony audits).
//
// The envelope is reconstructed from action (operatorpayload.ActionContent with
// operatorpayload.ActionShell), targets, nonce and expiresAt. Admission window, shared
// by both credential types: expiresAt must not be past nor further than
// operatorpayload.ActionEnvelopeMaxTTL from now, and the signed targets must be exactly
// the one steward the request addresses (stewardID). Nonce single-use is the steward's
// job and is not tracked here.
//
// The WebAuthn branch is stateless. handleOperatorPayloadSignFinish has already run
// ValidateLogin, checked the sign count and persisted the advanced count, so this
// branch neither checks nor updates it — repeating the check would reject every valid
// assertion. The caller is the authenticated principal in ctx, never a client-supplied
// account, and the credential must be one of that account's own.
//
// The X.509 branch is bound to the same caller: the certificate must carry the account ID of
// the authenticated principal in ctx and that account must hold operator-payload:sign. The
// returned identifier accompanies a binding or grant failure (see operatorCertBindingReason),
// so a caller can audit the refusal against the certificate that was presented.
//
// Callers report a failure to the client as "invalid operator signature" without
// detail, and log the returned error through logging.SanitizeLogValue.
func (s *Server) verifyOperatorActionEnvelope(ctx context.Context, stewardID string, action operatorpayload.Action, targets []string, nonce string, expiresAt time.Time, proof OperatorProof) (string, error) {
	content, err := operatorpayload.ActionContent(action)
	if err != nil {
		return "", fmt.Errorf("invalid operator action: %w", err)
	}
	return s.verifyOperatorEnvelope(ctx, stewardID, content, operatorpayload.ActionShell, operatorpayload.ActionEnvelopeMaxTTL, targets, nonce, expiresAt, proof)
}

// verifyOperatorEnvelope is the content-agnostic core of the operator envelope check:
// the caller supplies the canonical content, the envelope shell and the longest validity
// window (maxTTL) its envelope kind may carry. The admission window, targets rule and
// credential handling are those documented on verifyOperatorActionEnvelope.
func (s *Server) verifyOperatorEnvelope(ctx context.Context, stewardID string, content []byte, shell string, maxTTL time.Duration, targets []string, nonce string, expiresAt time.Time, proof OperatorProof) (string, error) {
	if stewardID == "" || len(targets) != 1 || targets[0] != stewardID {
		return "", fmt.Errorf("operator envelope targets must be exactly the addressed steward")
	}
	return s.verifyEnvelopeProof(ctx, operatorpayload.Envelope{
		Content:   content,
		Shell:     shell,
		Targets:   targets,
		Nonce:     nonce,
		ExpiresAt: expiresAt,
	}, maxTTL, proof)
}

// verifyEnvelopeProof checks envelope's validity window and its one proof, and returns
// the ID of the credential that signed it. What the targets may be is the caller's rule.
func (s *Server) verifyEnvelopeProof(ctx context.Context, envelope operatorpayload.Envelope, maxTTL time.Duration, proof OperatorProof) (string, error) {
	if (proof.X509 == nil) == (proof.WebAuthn == nil) {
		return "", fmt.Errorf("operator proof must carry exactly one credential type")
	}
	now := time.Now()
	if !envelope.ExpiresAt.After(now) {
		return "", fmt.Errorf("operator envelope has expired")
	}
	if envelope.ExpiresAt.After(now.Add(maxTTL)) {
		return "", fmt.Errorf("operator envelope expiry exceeds the %s maximum", maxTTL)
	}

	if proof.X509 != nil {
		return s.verifyActionX509(ctx, envelope, proof.X509)
	}
	return s.verifyActionWebAuthn(ctx, envelope, proof.WebAuthn)
}

// verifyActionX509 verifies the signature over envelope, then the signing certificate and its
// binding to the authenticated principal in ctx (verifyOperatorSigningCertificate). Like the
// WebAuthn branch it names the caller from ctx, never from the request: a certificate bound to
// another account, or whose owner no longer holds operator-payload:sign, is refused. The
// certificate serial accompanies a binding or grant error so the refusal can be audited.
func (s *Server) verifyActionX509(ctx context.Context, envelope operatorpayload.Envelope, proof *OperatorX509Proof) (string, error) {
	if proof.Algorithm == "" || proof.Value == "" || proof.PublicKey == "" {
		return "", fmt.Errorf("incomplete x509 operator proof")
	}
	canonical, err := operatorpayload.CanonicalBytes(envelope)
	if err != nil {
		return "", fmt.Errorf("invalid operator envelope: %w", err)
	}
	if err := scriptmodule.VerifyScriptSignature(canonical, &scriptmodule.ScriptSignature{
		Algorithm: proof.Algorithm,
		Signature: proof.Value,
		PublicKey: proof.PublicKey,
	}, scriptmodule.ShellType(envelope.Shell), scriptmodule.ModuleSigningConfig{TrustMode: scriptmodule.TrustModeAnyValid}); err != nil {
		return "", fmt.Errorf("invalid operator signature: %w", err)
	}
	return s.verifyOperatorSigningCertificate(ctx, proof.PublicKey)
}

func (s *Server) verifyActionWebAuthn(ctx context.Context, envelope operatorpayload.Envelope, proof *OperatorWebAuthnProof) (string, error) {
	if len(proof.AuthenticatorData) == 0 || len(proof.ClientDataJSON) == 0 || len(proof.Signature) == 0 || len(proof.CredentialID) == 0 {
		return "", fmt.Errorf("incomplete webauthn operator proof")
	}
	principal, _ := ctx.Value(principalContextKey).(*Principal)
	if principal == nil {
		return "", fmt.Errorf("webauthn operator proof requires an authenticated principal")
	}
	acct, err := s.getAccountByID(ctx, principal.ID)
	if err != nil {
		return "", fmt.Errorf("load operator account: %w", err)
	}
	if acct == nil {
		return "", fmt.Errorf("operator account not found")
	}

	// Issue #6143: a software credential the policy no longer permits is not registered
	// as far as the proof is concerned.
	permitted, _ := s.permittedAccountView(ctx, acct)
	stored, err := s.VerifyAssertion(permitted, envelope, proof)
	if err != nil {
		return "", err
	}

	// Credential authority, as the steward applies it: a registered passkey says nothing
	// about whether its owner may sign an operator payload.
	if !accountHoldsOperatorPayloadSigning(acct) {
		return "", fmt.Errorf("credential owner does not hold %s", OperatorPayloadSignGrant)
	}
	return hex.EncodeToString(stored.ID), nil
}
