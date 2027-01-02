// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

package commands

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	transportpb "github.com/cfgis/cfgms/api/proto/transport"
	"github.com/cfgis/cfgms/features/config/signature"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
)

const (
	// maxOpeningFieldLen bounds each text field of a table opening in bytes.
	maxOpeningFieldLen = 256
	// maxOpeningManifestLen bounds the signed roster of a live query in bytes.
	maxOpeningManifestLen = 1 << 20
)

// VerifyTableOpening checks that a person opened the risky osquery table o.Table for the
// query set o.QuerySetId. It rebuilds the envelope the person signed from the fields of o
// and verifies the passkey assertion over it, against signerManifest: the roster signed by
// the controller. The roster must carry a signature that this steward accepts on a command
// now, so a signing certificate that it has dropped signs no roster, and its signer must
// chain to the controller CA roots of this steward. The credential must hold
// openRiskyTableGrant in the roster, and its account must cover the tenant of this steward
// and the tenant that owns the query set.
//
// It differs from the envelope of a command in these ways:
//   - o.ExpiresAt is part of the signed bytes but is not compared with the clock: it ends
//     the signing ceremony, not the opening (operatorpayload.TableOpeningCeremonyTTL).
//   - The nonce is not claimed, because one opening serves many queries.
//   - The manifest is held to webauthnManifestMaxAge only. It neither meets nor moves
//     webauthnManifestFloor. A live query overtakes the commands that wait in a queue, so
//     its newer manifest would make this steward refuse the older one of a waiting script.
//   - A locked steward refuses every opening. Its trust comes from the signer chain that a
//     command carries, and a live query carries none.
//
// What the steward cannot check, because nothing tells it: that the caller of the query has
// the query set, that the set still has the opening, and that the tenant of the set is above
// its own. Every failure wraps ErrUnauthenticatedCommand.
func (h *Handler) VerifyTableOpening(o *transportpb.OsqueryTableOpening, signerManifest string) error {
	if err := h.verifyTableOpening(o, signerManifest); err != nil {
		return fmt.Errorf("%w: table opening: %w", ErrUnauthenticatedCommand, err)
	}
	return nil
}

func (h *Handler) verifyTableOpening(o *transportpb.OsqueryTableOpening, signerManifest string) error {
	h.mu.RLock()
	current := h.verifier
	h.mu.RUnlock()
	switch {
	case h.locked != nil:
		return errors.New("a locked steward accepts none")
	case emptyPool(h.controllerCARoots):
		return errors.New("no controller CA is configured")
	case current == nil:
		return errors.New("no signing certificate of the controller is configured")
	case signerManifest == "":
		return errors.New("the signed roster is missing")
	case len(signerManifest) > maxOpeningManifestLen:
		return fmt.Errorf("the signed roster is longer than %d bytes", maxOpeningManifestLen)
	}
	envelope, err := tableOpeningEnvelope(o)
	if err != nil {
		return err
	}
	proof, err := json.Marshal(webauthnAssertionProof{
		AuthenticatorData:  o.GetAuthenticatorData(),
		ClientDataJSON:     o.GetClientDataJson(),
		Signature:          o.GetSignature(),
		CredentialID:       o.GetCredentialId(),
		SignedManifestJSON: signerManifest,
	})
	if err != nil {
		return fmt.Errorf("build webauthn proof: %w", err)
	}
	verifier := &webauthnOperatorCredentialVerifier{
		caRoots:       h.controllerCARoots,
		stewardTenant: h.tenantID,
		grant:         openRiskyTableGrant,
		ownerTenant:   o.GetTenantId(),
		currentSigner: func(roster []byte, sig *signature.ConfigSignature) error {
			return h.verifySafely(current, roster, sig)
		},
	}
	return verifier.Verify(envelope, proof)
}

// tableOpeningEnvelope rebuilds the envelope that the person signed for o.
func tableOpeningEnvelope(o *transportpb.OsqueryTableOpening) (operatorpayload.Envelope, error) {
	for _, f := range []struct{ name, value string }{
		{"table", o.GetTable()},
		{"query set ID", o.GetQuerySetId()},
		{"tenant ID", o.GetTenantId()},
		{"nonce", o.GetNonce()},
		{"expiry", o.GetExpiresAt()},
	} {
		if len(f.value) > maxOpeningFieldLen {
			return operatorpayload.Envelope{}, fmt.Errorf("the %s is longer than %d bytes", f.name, maxOpeningFieldLen)
		}
	}
	expiresAt, err := time.Parse(time.RFC3339, o.GetExpiresAt())
	if err != nil {
		return operatorpayload.Envelope{}, fmt.Errorf("invalid expiry: %w", err)
	}
	// The signed bytes hold the expiry in this one form, so another spelling of the same
	// time would verify too.
	if expiresAt.UTC().Format(time.RFC3339) != o.GetExpiresAt() {
		return operatorpayload.Envelope{}, errors.New("invalid expiry: not in UTC and whole seconds")
	}
	return operatorpayload.TableOpeningEnvelope(operatorpayload.TableOpening{
		TenantID: o.GetTenantId(), QuerySetID: o.GetQuerySetId(), Table: o.GetTable(),
	}, o.GetNonce(), expiresAt)
}
