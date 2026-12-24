// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// A certificate directory belongs to one node, so every issued payload-signing certificate is
// also recorded in the secret store, which all nodes of a cluster share. A record holds public
// data only: the certificate, its serial and its ClientID (the owning account's ID).
const (
	signingCertificateSecretType = "payload_signing_certificate"
	signingCertificateKeyPrefix  = "payload-signing-cert-"

	// signingCertificateRecordTenant is where every record is stored, whatever the owning
	// account's tenant is: an account can move to another tenant, its certificates do not.
	signingCertificateRecordTenant = audit.SystemTenantID

	signingCertificateMetaSerial   = "serial"
	signingCertificateMetaClientID = "client_id"
	signingCertificateMetaPEM      = "certificate_pem"

	// signingCertificateUnbindTimeout bounds the removal of a binding, which outlives its request.
	signingCertificateUnbindTimeout = 5 * time.Second
)

// bindIssuedCertificate binds a certificate this node has just issued to username's account and
// then records it. The record comes last, so that a request whose bind fails has written nothing
// to the shared store that would have to be cleaned up. When the record cannot be written, the
// certificate is given to revokeUnusedCertificate, and one attempt is made to remove its binding:
// when that fails too, it is logged and the binding may stay on the account.
func (s *Server) bindIssuedCertificate(ctx context.Context, username string, issued *cert.Certificate, binding CertBinding, actingPrincipalID string) error {
	if err := s.bindCertOnAccount(ctx, username, binding, actingPrincipalID); err != nil {
		s.revokeUnusedCertificate(issued.SerialNumber, "it could not be bound to its account")
		return fmt.Errorf("bind certificate to account: %w", err)
	}
	if err := s.recordIssuedSigningCertificate(ctx, issued); err != nil {
		s.unbindUnusedCertificate(ctx, username, issued.SerialNumber, actingPrincipalID)
		return err
	}
	return nil
}

// unbindUnusedCertificate removes the binding of a certificate whose request failed after the bind.
// The request may have failed because its client went away, so this does not end with the request.
func (s *Server) unbindUnusedCertificate(ctx context.Context, username, serial, actingPrincipalID string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), signingCertificateUnbindTimeout)
	defer cancel()
	// Another node may have changed the account since the bind. Reading it again brings this node's
	// copy up to date; the removal is refused as a conflict on an old one.
	_, err := s.getAccount(ctx, username)
	if err == nil {
		err = s.removeCertBindingFromAccount(ctx, username, serial, actingPrincipalID)
	}
	if err != nil {
		s.logger.Error("Failed to remove the binding of a certificate whose request failed",
			"serial", logging.SanitizeLogValue(serial),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// recordIssuedSigningCertificate records a certificate this node has just issued, so that every
// node knows it. A certificate that cannot be recorded is revoked and the error is returned: the
// issue request must then fail, because the certificate would work on this node only.
func (s *Server) recordIssuedSigningCertificate(ctx context.Context, issued *cert.Certificate) error {
	err := s.recordSigningCertificate(ctx, issued)
	if err == nil {
		return nil
	}
	s.revokeUnusedCertificate(issued.SerialNumber, "its record could not be written")
	return err
}

// revokeUnusedCertificate revokes a certificate that was signed for a request that then failed.
// cause says what failed, for the log when the revocation fails too. The certificate is then
// deleted from this node's directory instead: left there, it would be recorded for every node at
// the next start.
func (s *Server) revokeUnusedCertificate(serial, cause string) {
	err := s.certManager.Revoke(serial)
	if err == nil {
		return
	}
	s.logger.Error("Failed to revoke a certificate whose request failed; deleting it",
		"serial", logging.SanitizeLogValue(serial),
		"cause", cause,
		"error", logging.SanitizeLogValue(err.Error()))
	if err := s.certManager.DeleteCertificate(serial); err != nil {
		s.logger.Error("Failed to delete a certificate whose request failed",
			"serial", logging.SanitizeLogValue(serial),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// recordSigningCertificate writes the record of c. Writing it again stores the same content. It
// does nothing for a certificate that is not an account-bound payload-signing certificate, and
// nothing on a node with no secret store.
func (s *Server) recordSigningCertificate(ctx context.Context, c *cert.Certificate) error {
	if s.secretStore == nil {
		return nil
	}
	bound, err := isBoundSigningCertificate(c.CertificatePEM)
	if err != nil {
		return fmt.Errorf("read certificate to record: %w", err)
	}
	if !bound {
		return nil
	}
	if err := s.secretStore.StoreSecret(ctx, &secretsif.SecretRequest{
		Key:         signingCertificateKeyPrefix + c.SerialNumber,
		TenantID:    signingCertificateRecordTenant,
		CreatedBy:   audit.SystemUserID,
		Description: "issued payload-signing certificate",
		Tags:        []string{signingCertificateSecretType},
		Metadata: map[string]string{
			secretsif.MetadataKeySecretType: signingCertificateSecretType,
			signingCertificateMetaSerial:    c.SerialNumber,
			signingCertificateMetaClientID:  c.ClientID,
			signingCertificateMetaPEM:       string(c.CertificatePEM),
		},
	}); err != nil {
		return fmt.Errorf("record payload-signing certificate: %w", err)
	}
	return nil
}

// isBoundSigningCertificate reports whether certPEM carries both the payload-signing marker and
// an account binding.
func isBoundSigningCertificate(certPEM []byte) (bool, error) {
	parsed, err := cert.ParseCertificateFromPEM(certPEM)
	if err != nil {
		return false, err
	}
	_, bound := cert.AccountBindingFromCertificate(parsed)
	return bound && cert.HasPayloadSigningMarker(parsed), nil
}

// recordLocalSigningCertificates records every unexpired account-bound payload-signing
// certificate in this node's certificate directory that has no record yet, so certificates issued before records
// existed are known to every node once the node that holds them has started. One certificate that
// cannot be read or recorded does not keep the others from being recorded.
func (s *Server) recordLocalSigningCertificates(ctx context.Context) error {
	if s.certManager == nil || s.secretStore == nil {
		return nil
	}
	records, err := s.signingCertificateRecords(ctx)
	if err != nil {
		return err
	}
	local, err := s.unrecordedLocalCertificates(records)
	if err != nil {
		return err
	}
	var errs []error
	for _, info := range local {
		if !info.IsValid {
			continue
		}
		stored, err := s.certManager.GetCertificate(info.SerialNumber)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := s.recordSigningCertificate(ctx, stored); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// signingCertificateRecords returns every recorded payload-signing certificate. A record that
// cannot be read is logged and left out, so it cannot hide the others.
func (s *Server) signingCertificateRecords(ctx context.Context) ([]*cert.Certificate, error) {
	if s.secretStore == nil {
		return nil, nil
	}
	metas, err := s.secretStore.ListSecrets(ctx, &secretsif.SecretFilter{
		TenantID:  signingCertificateRecordTenant,
		KeyPrefix: signingCertificateKeyPrefix,
		Tags:      []string{signingCertificateSecretType},
		Metadata:  map[string]string{secretsif.MetadataKeySecretType: signingCertificateSecretType},
	})
	if err != nil {
		return nil, fmt.Errorf("list payload-signing certificate records: %w", err)
	}
	records := make([]*cert.Certificate, 0, len(metas))
	for _, meta := range metas {
		record, err := signingCertificateFromMetadata(meta.Metadata)
		if err != nil {
			s.logger.Warn("Skipping unreadable payload-signing certificate record",
				"serial", logging.SanitizeLogValue(meta.Metadata[signingCertificateMetaSerial]),
				"error", logging.SanitizeLogValue(err.Error()))
			continue
		}
		records = append(records, record)
	}
	return records, nil
}

// signingCertificateRecord returns the recorded certificate with this serial, or nil when there
// is none.
func (s *Server) signingCertificateRecord(ctx context.Context, serial string) (*cert.Certificate, error) {
	// The serial can come from a URL path; only a well-formed one is made part of a store key.
	if s.secretStore == nil || !certSerialRE.MatchString(serial) {
		return nil, nil
	}
	secret, err := s.secretStore.GetSecret(ctx, signingCertificateRecordTenant+"/"+signingCertificateKeyPrefix+serial)
	if errors.Is(err, secretsif.ErrSecretNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read payload-signing certificate record: %w", err)
	}
	return signingCertificateFromMetadata(secret.Metadata)
}

// signingCertificateFromMetadata rebuilds a certificate from its record. Every field but ClientID
// comes from the certificate itself. The fingerprint and issuer chain are left empty: no reader of
// a record uses them.
func signingCertificateFromMetadata(meta map[string]string) (*cert.Certificate, error) {
	certPEM := []byte(meta[signingCertificateMetaPEM])
	parsed, err := cert.ParseCertificateFromPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("parse recorded certificate: %w", err)
	}
	now := time.Now()
	return &cert.Certificate{
		Type:           cert.CertificateTypeClient,
		CommonName:     parsed.Subject.CommonName,
		SerialNumber:   parsed.SerialNumber.String(),
		CreatedAt:      parsed.NotBefore,
		ExpiresAt:      parsed.NotAfter,
		IsValid:        now.Before(parsed.NotAfter) && now.After(parsed.NotBefore),
		CertificatePEM: certPEM,
		Issuer:         parsed.Issuer.CommonName,
		ClientID:       meta[signingCertificateMetaClientID],
	}, nil
}

// unrecordedLocalCertificates returns the certificates of this node's certificate directory whose
// serial is not in records.
func (s *Server) unrecordedLocalCertificates(records []*cert.Certificate) ([]*cert.CertificateInfo, error) {
	infos, err := s.certManager.ListCertificates()
	if err != nil {
		return nil, fmt.Errorf("list certificates: %w", err)
	}
	recorded := make(map[string]bool, len(records))
	for _, record := range records {
		recorded[record.SerialNumber] = true
	}
	var rest []*cert.CertificateInfo
	for _, info := range infos {
		if !recorded[info.SerialNumber] {
			rest = append(rest, info)
		}
	}
	return rest, nil
}

// isCertificateNotFound reports whether err is the certificate directory's answer for a serial it
// does not hold.
func isCertificateNotFound(err error) bool {
	return strings.Contains(err.Error(), "not found")
}

// knownCertificate returns the certificate with this serial from this node's certificate
// directory or, for a payload-signing certificate another node issued, from its record. It
// returns nil when neither has it.
func (s *Server) knownCertificate(ctx context.Context, serial string) (*cert.Certificate, error) {
	local, localErr := s.certManager.GetCertificate(serial)
	if localErr == nil {
		return local, nil
	}
	record, err := s.signingCertificateRecord(ctx, serial)
	if err != nil || record != nil {
		return record, err
	}
	if isCertificateNotFound(localErr) {
		return nil, nil
	}
	return nil, localErr
}

// knownCertificates lists this node's certificates together with every recorded payload-signing
// certificate, each serial once and newest first. A non-empty commonName keeps only the
// certificates issued to that name.
func (s *Server) knownCertificates(ctx context.Context, commonName string) ([]*cert.CertificateInfo, error) {
	infos, err := s.localCertificates(commonName)
	if err != nil {
		return nil, err
	}
	records, err := s.signingCertificateRecords(ctx)
	if err != nil {
		return nil, err
	}
	local := make(map[string]bool, len(infos))
	for _, info := range infos {
		local[info.SerialNumber] = true
	}
	for _, record := range records {
		if !local[record.SerialNumber] && (commonName == "" || record.CommonName == commonName) {
			infos = append(infos, certificateInfoOf(record))
		}
	}
	sort.SliceStable(infos, func(i, j int) bool { return infos[i].CreatedAt.After(infos[j].CreatedAt) })
	return infos, nil
}

// localCertificates lists the certificates in this node's certificate directory, only those
// issued to commonName when it is not empty.
func (s *Server) localCertificates(commonName string) ([]*cert.CertificateInfo, error) {
	if commonName != "" {
		return s.certManager.GetCertificateByCommonName(commonName)
	}
	return s.certManager.ListCertificates()
}

// certificateInfoOf is the listing form of c, with the expiry fields the certificate directory
// computes for its own entries.
func certificateInfoOf(c *cert.Certificate) *cert.CertificateInfo {
	days := int(time.Until(c.ExpiresAt).Hours() / 24)
	return &cert.CertificateInfo{
		Type:                c.Type,
		CommonName:          c.CommonName,
		SerialNumber:        c.SerialNumber,
		CreatedAt:           c.CreatedAt,
		ExpiresAt:           c.ExpiresAt,
		IsValid:             c.IsValid,
		Issuer:              c.Issuer,
		ClientID:            c.ClientID,
		DaysUntilExpiration: days,
		NeedsRenewal:        days < 30,
	}
}
