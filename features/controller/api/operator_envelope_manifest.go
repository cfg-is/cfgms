// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 CFGMS Contributors

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	stewardosquery "github.com/cfgis/cfgms/features/controller/osquery"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/operatorpayload"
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
	creds, err := s.buildAuthorizedWebAuthnCredentials(ctx)
	if err != nil {
		return "", err
	}
	return s.signedWebAuthnManifest(s.filterWebAuthnCredentialsForSteward(ctx, creds, tenantID))
}

// errOpeningRosterTooLong means that a steward would refuse the roster of the openings for
// its length. The revoked certificates of the fleet and the tenants below that of a person
// are in it. Nothing was sent.
var errOpeningRosterTooLong = errors.New("the signed roster for the opened tables is too long")

// proveOpenings gives the openings of each check the signed roster that a steward verifies
// them with. Without an opening it reads no account and signs nothing. openers are the
// accounts that the openings were decided with (queryAsker); no other account is read. A
// roster names only the passkeys that signed the openings it goes with, so a device learns
// of no other operator.
func (s *Server) proveOpenings(ctx context.Context, openers *openerAccounts, checks []stewardosquery.QueryCheck) error {
	manifests := map[string]string{} // by the signers
	for i, check := range checks {
		if check.Openings == nil {
			continue
		}
		key := ""
		for _, signer := range check.Openings.Signers {
			key += fmt.Sprintf("%q:%x,", signer.AccountID, signer.CredentialID)
		}
		if _, signed := manifests[key]; !signed {
			manifest, err := s.openingRoster(ctx, openers, check.Openings.Signers)
			if err != nil {
				return err
			}
			manifests[key] = manifest
		}
		checks[i].Openings = check.Openings.WithManifest(manifests[key])
	}
	return nil
}

// openingRoster returns the signed manifest whose roster has the passkeys of signers, and
// no other passkey of their accounts.
func (s *Server) openingRoster(ctx context.Context, openers *openerAccounts, signers []stewardosquery.OpeningSigner) (string, error) {
	var creds []AuthorizedWebAuthnCredential
	coveredByTenant := map[string][]string{}
	for _, signer := range signers {
		acct, err := openers.account(ctx, signer.AccountID)
		if err != nil {
			return "", err
		}
		for _, entry := range s.webAuthnRosterEntries(ctx, acct, coveredByTenant) {
			if bytes.Equal(entry.CredentialID, signer.CredentialID) {
				creds = append(creds, entry)
			}
		}
	}
	sortWebAuthnRoster(creds)
	creds = slices.CompactFunc(creds, func(a, b AuthorizedWebAuthnCredential) bool {
		return bytes.Equal(a.CredentialID, b.CredentialID)
	})
	manifest, err := s.signedWebAuthnManifest(creds)
	if err != nil {
		return "", err
	}
	if len(manifest) > operatorpayload.MaxTableOpeningRosterBytes {
		s.logger.Error("Question over an opened table refused: a steward takes no roster of this length",
			"roster_bytes", len(manifest), "limit_bytes", operatorpayload.MaxTableOpeningRosterBytes)
		return "", errOpeningRosterTooLong
	}
	return manifest, nil
}

// signedWebAuthnManifest returns the signed revocation manifest whose roster is creds, as
// JSON.
func (s *Server) signedWebAuthnManifest(creds []AuthorizedWebAuthnCredential) (string, error) {
	if s.certManager == nil {
		return "", fmt.Errorf("certificate manager not available")
	}

	manifest, err := buildRevocationManifest(s.certManager)
	if err != nil {
		return "", err
	}
	manifest.AuthorizedWebAuthnCredentials = creds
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
