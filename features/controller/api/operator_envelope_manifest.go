// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/cfgis/cfgms/pkg/cert"
)

// BuildWebAuthnManifestForSteward is buildWebAuthnManifestForSteward for the
// workflow run step, which records it on the queue entry of a person's WebAuthn
// run signature over a library script run (Epic #6900).
func (s *Server) BuildWebAuthnManifestForSteward(ctx context.Context, stewardID string) (string, error) {
	return s.buildWebAuthnManifestForSteward(ctx, stewardID)
}

// buildWebAuthnManifestForSteward returns the CA-signed WebAuthn roster manifest JSON
// (a SignedRevocationManifest) a steward needs to independently re-verify a
// WebAuthn-signed operator envelope, for attaching to the forwarded command as
// "webauthn_manifest". The roster is narrowed to the operators whose tenant scope covers
// the steward, exactly as handleGetStewardRevocationManifest does. A steward whose fleet
// status (service.FleetStatus) is terminal is refused, on every controller node alike.
//
// It is built at API enqueue time; the steward's webauthnManifestMaxAge (15 minutes)
// comfortably covers the queue dwell. The controller signs the manifest only; the
// operator's assertion is forwarded intact and never re-signed or stripped.
func (s *Server) buildWebAuthnManifestForSteward(ctx context.Context, stewardID string) (string, error) {
	if s.controllerService == nil {
		return "", fmt.Errorf("steward registry not available")
	}
	info, known := s.fleetStewardInfo(ctx, stewardID)
	if !known {
		return "", fmt.Errorf("steward is not registered")
	}
	if _, terminal := terminalStewardManifestStatuses[info.Status]; terminal {
		return "", fmt.Errorf("steward is in a terminal status")
	}
	return s.buildWebAuthnManifestForTenant(ctx, info.TenantID)
}

// buildWebAuthnManifestForTenant is buildWebAuthnManifestForSteward for a steward of
// tenantID whose status the caller has checked. It needs no registry entry, so it
// also serves a steward that only the durable store knows.
func (s *Server) buildWebAuthnManifestForTenant(ctx context.Context, tenantID string) (string, error) {
	if s.certManager == nil {
		return "", fmt.Errorf("certificate manager not available")
	}

	manifest, err := buildRevocationManifest(s.certManager)
	if err != nil {
		return "", err
	}
	creds, err := s.buildAuthorizedWebAuthnCredentials(ctx)
	if err != nil {
		return "", err
	}
	manifest.AuthorizedWebAuthnCredentials = s.filterWebAuthnCredentialsForSteward(ctx, creds, tenantID)
	manifest.WebAuthnRelyingParty = s.webAuthnRelyingPartyBinding()

	sig, err := signRevocationManifest(s.certManager, manifest)
	if err != nil {
		return "", err
	}
	signingCert, err := s.certManager.GetCurrentCertForPurpose(cert.PurposeSigning)
	if err != nil {
		return "", fmt.Errorf("get signing certificate: %w", err)
	}
	out, err := json.Marshal(SignedRevocationManifest{
		Manifest:             *manifest,
		Signature:            sig,
		SignerCertificatePEM: string(signingCert.CertificatePEM),
	})
	if err != nil {
		return "", fmt.Errorf("marshal manifest: %w", err)
	}
	return string(out), nil
}
