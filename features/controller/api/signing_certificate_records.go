// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package api

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"

	"github.com/cfgis/cfgms/pkg/audit"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
	secretsif "github.com/cfgis/cfgms/pkg/secrets/interfaces"
	"github.com/cfgis/cfgms/pkg/storage/interfaces/business"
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
	if err := s.secretStore.StoreSecret(ctx, certificateRecordRequest(
		signingCertificateSecretType, signingCertificateKeyPrefix+c.SerialNumber, "issued payload-signing certificate",
		map[string]string{
			signingCertificateMetaSerial:   c.SerialNumber,
			signingCertificateMetaClientID: c.ClientID,
			signingCertificateMetaPEM:      string(c.CertificatePEM),
		})); err != nil {
		return fmt.Errorf("record payload-signing certificate: %w", err)
	}
	return nil
}

// certificateRecordRequest is the stored form of every certificate record: metadata only, with
// secretType as its type and its tag.
func certificateRecordRequest(secretType, key, description string, fields map[string]string) *secretsif.SecretRequest {
	metadata := maps.Clone(fields)
	metadata[secretsif.MetadataKeySecretType] = secretType
	return &secretsif.SecretRequest{
		Key:         key,
		TenantID:    signingCertificateRecordTenant,
		CreatedBy:   audit.SystemUserID,
		Description: description,
		Tags:        []string{secretType},
		Metadata:    metadata,
	}
}

// listCertificateRecords returns the records of one type whose key starts with keyPrefix, read
// from the shared store. A record that cannot be read is left out.
func (s *Server) listCertificateRecords(ctx context.Context, secretType, keyPrefix string) ([]*secretsif.SecretMetadata, error) {
	return s.secretStore.ListSecrets(ctx, certificateRecordFilter(secretType, keyPrefix))
}

// listWithUnreadable is listCertificateRecords with the records that cannot be read, marked
// Unreadable. It selects by tag and key prefix only, so a record is listed whatever its content is.
func (s *Server) listWithUnreadable(ctx context.Context, secretType, keyPrefix string) ([]*secretsif.SecretMetadata, error) {
	filter := certificateRecordFilter(secretType, keyPrefix)
	filter.IncludeUnreadable, filter.Metadata = true, nil
	return s.secretStore.ListSecrets(ctx, filter)
}

func certificateRecordFilter(secretType, keyPrefix string) *secretsif.SecretFilter {
	return &secretsif.SecretFilter{
		TenantID:  signingCertificateRecordTenant,
		KeyPrefix: keyPrefix,
		Tags:      []string{secretType},
		Metadata:  map[string]string{secretsif.MetadataKeySecretType: secretType},
	}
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
	metas, err := s.listCertificateRecords(ctx, signingCertificateSecretType, signingCertificateKeyPrefix)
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

// Each steward certificate has a record of its own in the same store, so that every node knows
// it, and a steward has one entry that names its current certificate once a node has issued one or
// accepted a connection on one. Both are filed under the common name of the certificate, which is
// the steward ID a connection is admitted as.
const (
	stewardCertificateSecretType = "steward_certificate"
	stewardCertificateKeyPrefix  = "steward-cert-"

	currentStewardCertificateSecretType = "current_steward_certificate"
	currentStewardCertificateKeyPrefix  = "current-steward-cert-"

	stewardCertificateMetaCommonName = "common_name"
	stewardCertificateMetaIssuedAt   = "issued_at"
	stewardCertificateMetaExpiresAt  = "expires_at"

	currentStewardCertificateMetaIssued   = "last_issued"
	currentStewardCertificateMetaAccepted = "last_accepted"

	currentStewardCertificateMetaRotation     = "rotation"
	currentStewardCertificateMetaStatusBefore = "status_before_rotation"
	currentStewardCertificateMetaApproval     = "approval_required"
	currentStewardCertificateMetaLastSuccess  = "last_successful_rotation"

	// stewardCertificateMaxIDLength keeps a record key inside the length limits of the stores.
	stewardCertificateMaxIDLength = 128

	// currentStewardCertificateAttempts bounds the compare-and-swap of an entry that other nodes
	// change at the same time.
	currentStewardCertificateAttempts = 10

	// stewardCertificateStoreTimeout bounds the store work for one certificate.
	stewardCertificateStoreTimeout = 5 * time.Second

	// stewardCertificateStartWait is how long New waits for this node's certificate directory to
	// be recorded. The step goes on in the background after that.
	stewardCertificateStartWait = 10 * time.Second

	// stewardRevocationTimeout bounds the store work of one revocation.
	stewardRevocationTimeout = 10 * time.Second

	// stewardRevocationPasses bounds how often a revocation looks again because a certificate was
	// issued while it ran.
	stewardRevocationPasses = 5

	// stewardCertificateRetryInterval is the time between two attempts of that step.
	stewardCertificateRetryInterval = 30 * time.Second
)

// errCurrentStewardCertificateContended is returned when the entry of a steward kept changing
// while it was written.
var errCurrentStewardCertificateContended = errors.New("the entry on the steward's current certificate kept changing during the write")

// stewardCertificate is what a record says about one certificate of a steward. The times are
// zero, and the client ID is empty, when they are not known.
type stewardCertificate struct {
	StewardID string // the common name
	ClientID  string
	Serial    string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

func stewardCertificateOf(c *cert.Certificate) stewardCertificate {
	return stewardCertificate{
		StewardID: c.CommonName, ClientID: c.ClientID, Serial: c.SerialNumber, IssuedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt,
	}
}

// recordable reports whether c can have a record: its common name has the form of a steward ID
// that a route accepts. That form has no ".", so the prefix of one steward's records never
// matches a record of another.
func (c stewardCertificate) recordable() bool {
	return recordableStewardID(c.StewardID) && certSerialRE.MatchString(c.Serial)
}

func recordableStewardID(id string) bool {
	return len(id) <= stewardCertificateMaxIDLength && identifierRegex.MatchString(id)
}

func (c stewardCertificate) recordKey() string {
	return stewardCertificateRecordPrefix(c.StewardID) + c.Serial
}

// stewardCertificateRecordPrefix is the key prefix of the records of one steward, and of no other.
func stewardCertificateRecordPrefix(stewardID string) string {
	return stewardCertificateKeyPrefix + stewardID + "."
}

// recordStewardCertificate writes the record of c. Writing it again stores the same content.
func (s *Server) recordStewardCertificate(ctx context.Context, c stewardCertificate) error {
	if err := s.secretStore.StoreSecret(ctx, c.recordRequest()); err != nil {
		return fmt.Errorf("record steward certificate: %w", err)
	}
	return nil
}

func (c stewardCertificate) recordRequest() *secretsif.SecretRequest {
	fields := map[string]string{
		signingCertificateMetaSerial:     c.Serial,
		stewardCertificateMetaCommonName: c.StewardID,
	}
	if c.ClientID != "" {
		fields[signingCertificateMetaClientID] = c.ClientID
	}
	if !c.IssuedAt.IsZero() {
		fields[stewardCertificateMetaIssuedAt] = c.IssuedAt.UTC().Format(time.RFC3339)
	}
	if !c.ExpiresAt.IsZero() {
		fields[stewardCertificateMetaExpiresAt] = c.ExpiresAt.UTC().Format(time.RFC3339)
	}
	return certificateRecordRequest(stewardCertificateSecretType, c.recordKey(), "issued steward certificate", fields)
}

// recordIssuedStewardCertificate records a certificate this node has just issued to a steward and
// names it as the last one issued. It runs before the certificate is handed out. When it fails,
// the certificate is given to revokeUnusedCertificate and the issue request must fail. A caller that
// goes away does not stop the writes.
func (s *Server) recordIssuedStewardCertificate(ctx context.Context, issued stewardCertificate) error {
	return s.recordNewStewardCertificate(ctx, issued, func(ctx context.Context) error {
		if err := s.recordStewardCertificate(ctx, issued); err != nil {
			return err
		}
		return s.updateCurrentStewardCertificate(ctx, issued.StewardID, func(entry *currentStewardCertificate) error {
			entry.LastIssued = issued.Serial
			entry.ApprovalRequired = false
			return nil
		})
	})
}

// recordSignedStewardCertificate is the first half of recordIssuedStewardCertificate, for a
// certificate that may still be withheld: a revocation finds it, and it is not named as current.
func (s *Server) recordSignedStewardCertificate(ctx context.Context, signed stewardCertificate) error {
	return s.recordNewStewardCertificate(ctx, signed, func(ctx context.Context) error {
		return s.recordStewardCertificate(ctx, signed)
	})
}

// nameIssuedStewardCertificate is the second half: the certificate is handed out next. claim looks
// at the entry in the same compare-and-swap and can refuse with errStewardChangedDuringRefresh.
func (s *Server) nameIssuedStewardCertificate(ctx context.Context, issued stewardCertificate, claim func(*currentStewardCertificate) error) error {
	return s.recordNewStewardCertificate(ctx, issued, func(ctx context.Context) error {
		return s.updateCurrentStewardCertificate(ctx, issued.StewardID, func(entry *currentStewardCertificate) error {
			entry.LastIssued = issued.Serial
			return claim(entry)
		})
	})
}

// recordNewStewardCertificate runs write for a certificate that is not handed out yet, and gives
// the certificate to revokeUnusedCertificate when write fails.
func (s *Server) recordNewStewardCertificate(ctx context.Context, c stewardCertificate, write func(context.Context) error) error {
	if s.secretStore == nil || !c.recordable() {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stewardCertificateStoreTimeout)
	defer cancel()
	err := write(ctx)
	if err != nil {
		cause := "its record could not be written"
		if errors.Is(err, errStewardChangedDuringRefresh) {
			cause = "the steward changed while it was issued"
		}
		s.revokeUnusedCertificate(c.Serial, cause)
	}
	return err
}

// readCertificateRecord returns the record stored at key, or nil when there is none. It reads the
// shared store and not this node's cache, so it sees what another node has just written.
func (s *Server) readCertificateRecord(ctx context.Context, key string) (*secretsif.Secret, error) {
	var record *secretsif.Secret
	var err error
	if direct, ok := s.secretStore.(secretsif.TenantSecretAccessor); ok {
		record, err = direct.GetTenantSecret(ctx, signingCertificateRecordTenant, key)
	} else {
		record, err = s.secretStore.GetSecret(ctx, keyRecordRef(signingCertificateRecordTenant, key))
	}
	if errors.Is(err, secretsif.ErrSecretNotFound) {
		return nil, nil
	}
	return record, err
}

// currentStewardCertificate names the certificates of a steward that are current: the last one a
// node issued and the last one a connection was accepted on. They differ while a new certificate
// has not reached the steward. An empty serial is not known. The entry also counts the rotations
// of the steward's credentials (stewardRotation).
type currentStewardCertificate struct {
	LastIssued   string
	LastAccepted string

	// Rotation is the count of the rotations that have started and of those that have succeeded.
	Rotation int
	// LastSuccess is the count that the last successful rotation left, 0 when none was.
	LastSuccess int
	// StatusBefore is the status the steward had before the rotations that are open. It is empty
	// while none is.
	StatusBefore business.StewardStatus
	// ApprovalRequired is set by a rotation that succeeds, and in an entry that replaces one that
	// could not be read: the next refresh waits for an approval.
	ApprovalRequired bool
}

// metadata is the stored form of the entry of stewardID.
func (c currentStewardCertificate) metadata(stewardID string) map[string]string {
	fields := map[string]string{
		stewardCertificateMetaCommonName:      stewardID,
		currentStewardCertificateMetaIssued:   c.LastIssued,
		currentStewardCertificateMetaAccepted: c.LastAccepted,
	}
	if c.Rotation > 0 {
		fields[currentStewardCertificateMetaRotation] = strconv.Itoa(c.Rotation)
		fields[currentStewardCertificateMetaLastSuccess] = strconv.Itoa(c.LastSuccess)
		fields[currentStewardCertificateMetaStatusBefore] = string(c.StatusBefore)
		fields[currentStewardCertificateMetaApproval] = strconv.FormatBool(c.ApprovalRequired)
	}
	return fields
}

func (c currentStewardCertificate) request(stewardID string) *secretsif.SecretRequest {
	return certificateRecordRequest(currentStewardCertificateSecretType,
		currentStewardCertificateKeyPrefix+stewardID, "current certificate of a steward", c.metadata(stewardID))
}

// currentStewardCertificate reads the entry of stewardID and its version. A steward with no entry
// has version 0.
func (s *Server) currentStewardCertificate(ctx context.Context, stewardID string) (currentStewardCertificate, int, error) {
	record, err := s.readCertificateRecord(ctx, currentStewardCertificateKeyPrefix+stewardID)
	if err != nil {
		return currentStewardCertificate{}, 0, fmt.Errorf("read the entry on the steward's current certificate: %w", err)
	}
	if record == nil {
		return currentStewardCertificate{}, 0, nil
	}
	entry := currentStewardCertificate{
		LastIssued:   record.Metadata[currentStewardCertificateMetaIssued],
		LastAccepted: record.Metadata[currentStewardCertificateMetaAccepted],
		StatusBefore: business.StewardStatus(record.Metadata[currentStewardCertificateMetaStatusBefore]),

		ApprovalRequired: record.Metadata[currentStewardCertificateMetaApproval] == "true",
	}
	for field, count := range map[string]*int{
		currentStewardCertificateMetaRotation:    &entry.Rotation,
		currentStewardCertificateMetaLastSuccess: &entry.LastSuccess,
	} {
		if stored := record.Metadata[field]; stored != "" {
			if *count, err = strconv.Atoi(stored); err != nil {
				return currentStewardCertificate{}, 0, fmt.Errorf("read the rotation count of the steward: %w", err)
			}
		}
	}
	return entry, record.Version, nil
}

// setCurrentStewardCertificate sets one field of the entry of stewardID to serial and keeps the
// others. It writes nothing when the field already has that value.
func (s *Server) setCurrentStewardCertificate(ctx context.Context, stewardID, field, serial string) error {
	return s.updateCurrentStewardCertificate(ctx, stewardID, func(entry *currentStewardCertificate) error {
		if field == currentStewardCertificateMetaIssued {
			entry.LastIssued = serial
		} else {
			entry.LastAccepted = serial
		}
		return nil
	})
}

// updateCurrentStewardCertificate changes the entry of stewardID with one compare-and-swap, and
// runs change again when another node changed the entry meanwhile. It writes nothing when change
// changes nothing or fails.
func (s *Server) updateCurrentStewardCertificate(ctx context.Context, stewardID string, change func(*currentStewardCertificate) error) error {
	for range currentStewardCertificateAttempts {
		stored, version, err := s.currentStewardCertificate(ctx, stewardID)
		if err != nil {
			return err
		}
		next := stored
		if err := change(&next); err != nil || next == stored {
			return err
		}
		req := next.request(stewardID)
		_, swapped, err := s.secretStore.CompareAndSwapSecret(ctx, keyRecordRef(req.TenantID, req.Key), version, req)
		if err != nil {
			return fmt.Errorf("write the entry on the steward's current certificate: %w", err)
		}
		if swapped {
			return nil
		}
	}
	return errCurrentStewardCertificateContended
}

// replaceUnreadableEntry replaces the entry of stewardID when it cannot be decrypted or parsed. The
// new one names no certificate and has the mark that the next refresh needs an approval. Its rotation
// count is one more than the stored version, because a write raises the version by one and the count by
// one at most: a refresh or rotation that is under way has noted a lower count. An entry that another
// node has replaced meanwhile stays as it is.
func (s *Server) replaceUnreadableEntry(ctx context.Context, stewardID string) error {
	key := currentStewardCertificateKeyPrefix + stewardID
	metas, err := s.listWithUnreadable(ctx, currentStewardCertificateSecretType, key)
	if err != nil {
		return fmt.Errorf("list the entry on the steward's current certificate: %w", err)
	}
	for _, meta := range metas {
		if meta.Key == key && meta.Unreadable {
			entry := currentStewardCertificate{Rotation: meta.Version + 1, ApprovalRequired: true}
			return s.replaceUnreadableRecord(ctx, entry.request(stewardID), meta.Version)
		}
	}
	return nil
}

// replaceUnreadableRecord writes req in the place of a record that cannot be decrypted or parsed.
// It writes nothing when the record is not at version any more, because another node has replaced it.
func (s *Server) replaceUnreadableRecord(ctx context.Context, req *secretsif.SecretRequest, version int) error {
	req.ReplaceUnreadable = true
	if _, _, err := s.secretStore.CompareAndSwapSecret(ctx, keyRecordRef(req.TenantID, req.Key), version, req); err != nil {
		return fmt.Errorf("replace a record that cannot be read: %w", err)
	}
	return nil
}

// recordPresentedStewardCertificate records the certificate a steward presents when it has no
// record yet.
func (s *Server) recordPresentedStewardCertificate(ctx context.Context, presented stewardCertificate) error {
	record, err := s.readCertificateRecord(ctx, presented.recordKey())
	if err != nil {
		return fmt.Errorf("read steward certificate record: %w", err)
	}
	if record != nil {
		return nil
	}
	return s.recordStewardCertificate(ctx, presented)
}

// presentedStewardCertificate describes the certificate with this serial that stewardID presents.
// The times come from the certificate of the connection ctx belongs to.
func presentedStewardCertificate(ctx context.Context, stewardID, serial string) stewardCertificate {
	presented := stewardCertificate{StewardID: stewardID, Serial: serial}
	if leaf := peerCertificateFromContext(ctx); leaf != nil && leaf.SerialNumber.String() == serial {
		presented.IssuedAt, presented.ExpiresAt = leaf.NotBefore, leaf.NotAfter
	}
	return presented
}

func peerCertificateFromContext(ctx context.Context) *x509.Certificate {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return nil
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.PeerCertificates) == 0 {
		return nil
	}
	return info.State.PeerCertificates[0]
}

// ObserveAcceptedPeer names the certificate of an accepted connection as the last one accepted
// from the steward, and records it when it has no record. A store that does not answer does not
// refuse the connection; the next connection tries again.
func (s *Server) ObserveAcceptedPeer(ctx context.Context, stewardID, serial string) {
	s.observeStewardCertificate(ctx, stewardID, serial, func(ctx context.Context, accepted stewardCertificate) error {
		current, _, err := s.currentStewardCertificate(ctx, stewardID)
		if err != nil || current.LastAccepted == serial {
			return err
		}
		if err := s.recordPresentedStewardCertificate(ctx, accepted); err != nil {
			return err
		}
		return s.setCurrentStewardCertificate(ctx, stewardID, currentStewardCertificateMetaAccepted, serial)
	})
}

// observeStewardCertificate runs record for the certificate a steward connects with, inside
// stewardCertificateStoreTimeout, and logs its failure. The steward may close the connection at once;
// that does not stop record.
func (s *Server) observeStewardCertificate(ctx context.Context, stewardID, serial string, record func(context.Context, stewardCertificate) error) {
	presented := presentedStewardCertificate(ctx, stewardID, serial)
	if s.secretStore == nil || !presented.recordable() {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stewardCertificateStoreTimeout)
	defer cancel()
	if err := record(ctx, presented); err != nil {
		s.logger.Warn("Failed to record the certificate a steward connected with",
			"steward_id", logging.SanitizeLogValue(stewardID),
			"serial", logging.SanitizeLogValue(serial),
			"error", logging.SanitizeLogValue(err.Error()))
	}
}

// recordLocalCertificates makes the certificates in this node's certificate directory known to
// every node. The steward certificates are recorded in the background: New waits for the first
// attempt for stewardCertificateStartWait, and a failed attempt is repeated until Close. While it
// is not done, requireStewardCertificatesRecorded refuses the actions that need the records.
func (s *Server) recordLocalCertificates() {
	if err := s.recordLocalSigningCertificates(context.Background()); err != nil {
		s.logger.Warn("Failed to record some of this node's payload-signing certificates; other nodes do not know them",
			"error", logging.SanitizeLogValue(err.Error()))
	}
	if s.certManager == nil || s.secretStore == nil {
		return
	}
	attempted := make(chan struct{})
	s.stewardCertificatesPending.Store(true)
	s.stewardCertificatesWG.Add(1)
	go func() {
		defer s.stewardCertificatesWG.Done()
		s.recordLocalStewardCertificatesUntilDone(s.shutdownContext(), attempted)
	}()
	select {
	case <-attempted:
	case <-time.After(stewardCertificateStartWait):
	}
}

// recordLocalStewardCertificatesUntilDone repeats recordLocalStewardCertificates until it
// succeeds or ctx ends, and closes attempted after the first attempt.
func (s *Server) recordLocalStewardCertificatesUntilDone(ctx context.Context, attempted chan<- struct{}) {
	err := s.recordLocalStewardCertificates(ctx)
	close(attempted)
	for err != nil {
		s.logger.Warn("Failed to record some of this node's steward certificates; trying again",
			"error", logging.SanitizeLogValue(err.Error()))
		select {
		case <-ctx.Done():
			return
		case <-time.After(stewardCertificateRetryInterval):
		}
		err = s.recordLocalStewardCertificates(ctx)
	}
	s.stewardCertificatesPending.Store(false)
}

// recordLocalStewardCertificates records every steward certificate in this node's certificate
// directory that has no record, expired ones included. It says nothing about which one is
// current: a different node may have issued a newer one.
func (s *Server) recordLocalStewardCertificates(ctx context.Context) error {
	metas, err := s.listCertificateRecords(ctx, stewardCertificateSecretType, stewardCertificateKeyPrefix)
	if err != nil {
		return fmt.Errorf("list steward certificate records: %w", err)
	}
	recorded := make(map[string]bool, len(metas))
	for _, meta := range metas {
		recorded[meta.Key] = true
	}
	infos, err := s.certManager.ListCertificates()
	if err != nil {
		return fmt.Errorf("list certificates: %w", err)
	}
	var errs []error
	for _, info := range infos {
		if err := ctx.Err(); err != nil {
			return err
		}
		if local, ok := s.localStewardCertificate(info); ok && !recorded[local.recordKey()] {
			errs = append(errs, s.recordLocalStewardCertificate(ctx, local))
		}
	}
	return errors.Join(errs...)
}

// recordLocalStewardCertificate writes one record of recordLocalStewardCertificates.
func (s *Server) recordLocalStewardCertificate(ctx context.Context, local stewardCertificate) error {
	ctx, cancel := context.WithTimeout(ctx, stewardCertificateStoreTimeout)
	defer cancel()
	return s.recordStewardCertificate(ctx, local)
}

// isOperatorCertificate reports whether c has a marker that only a person's certificate has.
func isOperatorCertificate(c *x509.Certificate) bool {
	return cert.HasPayloadSigningMarker(c) || cert.HasAdminMarker(c) || cert.HasRootScopeMarker(c)
}

// localStewardCertificate reports whether info can be the certificate of a steward: a client
// certificate with a recordable name and no operator marker, and not the one that this node
// presents to its peers. One whose content cannot be read is logged and left out.
func (s *Server) localStewardCertificate(info *cert.CertificateInfo) (stewardCertificate, bool) {
	if info.Type != cert.CertificateTypeClient || info.CommonName == s.localNodeID() {
		return stewardCertificate{}, false
	}
	stored, err := s.certManager.GetCertificate(info.SerialNumber)
	if err == nil {
		var parsed *x509.Certificate
		if parsed, err = cert.ParseCertificateFromPEM(stored.CertificatePEM); err == nil {
			local := stewardCertificateOf(stored)
			return local, local.recordable() && !isOperatorCertificate(parsed)
		}
	}
	s.logger.Warn("Skipping a certificate of this node that cannot be read",
		"serial", logging.SanitizeLogValue(info.SerialNumber),
		"error", logging.SanitizeLogValue(err.Error()))
	return stewardCertificate{}, false
}

// requireStewardCertificatesRecorded answers 503 while this node is still recording the steward
// certificates of its own directory. An action that revokes a steward's certificates calls it
// before it changes anything. On false the response has been written.
func (s *Server) requireStewardCertificatesRecorded(w http.ResponseWriter) bool {
	if !s.stewardCertificatesPending.Load() {
		return true
	}
	s.writeErrorResponse(w, http.StatusServiceUnavailable,
		"This node is still recording the steward certificates it holds; retry", "SERVICE_UNAVAILABLE")
	return false
}

// States of the current certificate in a StewardRevocation.
const (
	certificateRevokedNow    = "revoked_now"
	certificateRevokedBefore = "revoked_before"
)

// StewardRevocation is what revokeStewardCertificates did, in the form the routes answer it.
type StewardRevocation struct {
	// RevokedSerials are the serials that this call revoked.
	RevokedSerials []string `json:"revoked_serials"`
	// PreviouslyRevokedSerials are the serials that were revoked before this call.
	PreviouslyRevokedSerials []string `json:"previously_revoked_serials"`
	// CurrentCertificate is nil only when no revocation ran.
	CurrentCertificate *RevokedCurrentCertificate `json:"current_certificate,omitempty"`
}

// RevokedCurrentCertificate names the steward's current certificate. It has two serials when the
// last certificate issued is not the last one a connection was accepted on.
type RevokedCurrentCertificate struct {
	Serials []string `json:"serials"`
	// State is revoked_before when every serial was revoked before the call, else revoked_now.
	State string `json:"state"`
}

// withAuditDetails adds the outcome to the details of an audit event.
func (r StewardRevocation) withAuditDetails(details map[string]interface{}) map[string]interface{} {
	details["revoked_serials"] = r.RevokedSerials
	details["previously_revoked_serials"] = r.PreviouslyRevokedSerials
	if r.CurrentCertificate != nil {
		details["current_certificate"] = map[string]interface{}{
			"serials": r.CurrentCertificate.Serials, "state": r.CurrentCertificate.State,
		}
	}
	return details
}

// currentCertificateUnknownError is returned by revokeStewardCertificates when every known
// certificate of the steward is revoked and none of them is known to be its current one.
type currentCertificateUnknownError struct {
	revocation StewardRevocation
}

const stewardCertificatesNotFoundCode = "STEWARD_CERTIFICATES_NOT_FOUND"

func (e *currentCertificateUnknownError) Error() string {
	return fmt.Sprintf("no node knows which certificate the steward uses now; this call revoked %d known certificates",
		len(e.revocation.RevokedSerials))
}

// repeatAdvice says what lets the action succeed when it is repeated.
func (e *currentCertificateUnknownError) repeatAdvice() string {
	return "Not finished: " + e.Error() +
		". Repeat the command after the steward has connected once or got a new certificate through its refresh, " +
		"or decommission the device when it is gone for good"
}

// revokeStewardCertificates revokes every certificate of stewardID that a node of the cluster has
// recorded or that this node's directory holds, and says which ones it revoked, which ones were
// revoked before and which one is current. Success means that the current certificate is known
// and revoked. When none is known to be current, the error is a *currentCertificateUnknownError.
// When a record or the entry of the steward cannot be decrypted or parsed, every serial that is
// known is revoked, the record is replaced (replaceUnreadable) and the error is
// errCertificateRecordUnreadable.
// A revocation reaches the control plane through the admission gate (checkPeerRevocation), which
// open streams repeat. A caller that goes away does not stop it.
func (s *Server) revokeStewardCertificates(ctx context.Context, stewardID string) (StewardRevocation, error) {
	return s.newStewardRevocation(stewardID).execute(ctx)
}

func (s *Server) newStewardRevocation(stewardID string) *stewardRevocationRun {
	return &stewardRevocationRun{server: s, stewardID: stewardID, done: map[string]bool{},
		result: StewardRevocation{RevokedSerials: []string{}, PreviouslyRevokedSerials: []string{}}}
}

// execute is revokeStewardCertificates. A rotation and a link can execute their run again: the result then
// covers all of them.
func (r *stewardRevocationRun) execute(ctx context.Context) (StewardRevocation, error) {
	r.result.CurrentCertificate = nil // what an earlier call found can be out of date
	if r.server.secretStore == nil {
		return r.result, errors.New("the certificate records are not available")
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stewardRevocationTimeout)
	defer cancel()
	current, err := r.revokeAll(ctx)
	sort.Strings(r.result.RevokedSerials)
	sort.Strings(r.result.PreviouslyRevokedSerials)
	if err != nil {
		return r.result, err
	}
	if r.unreadable {
		return r.result, errors.Join(errCertificateRecordUnreadable, r.replaceUnreadable(ctx))
	}
	if len(current) == 0 {
		return r.result, &currentCertificateUnknownError{revocation: r.result}
	}
	r.result.CurrentCertificate = &RevokedCurrentCertificate{Serials: current, State: certificateRevokedBefore}
	for _, serial := range current {
		if slices.Contains(r.result.RevokedSerials, serial) {
			r.result.CurrentCertificate.State = certificateRevokedNow
		}
	}
	return r.result, nil
}

// stewardRevocationRun is one call of revokeStewardCertificates, or the calls of one rotation or link.
type stewardRevocationRun struct {
	server    *Server
	stewardID string
	done      map[string]bool // the serials looked at
	result    StewardRevocation
	listedFor currentStewardCertificate // the entry as it was before the last listing

	unreadable        bool           // a record or the entry could not be read, so the run cannot succeed
	replaceEntry      bool           // the entry is to be replaced
	unreadableRecords map[string]int // the serials in the names of the records to be replaced, with the version of each
}

// errCertificateRecordUnreadable is returned when the store holds a record on a steward's
// certificates that cannot be decrypted or parsed.
var errCertificateRecordUnreadable = errors.New("a record on the steward's certificates could not be read")

// readEntry reads the entry of the steward. One that cannot be decrypted or parsed counts as an
// entry that names no certificate, and the run cannot succeed.
func (r *stewardRevocationRun) readEntry(ctx context.Context) (currentStewardCertificate, error) {
	entry, _, err := r.server.currentStewardCertificate(ctx, r.stewardID)
	if errors.Is(err, secretsif.ErrSecretUndecryptable) {
		r.unreadable, r.replaceEntry = true, true
		return currentStewardCertificate{}, nil
	}
	return entry, err
}

// recordedSerials returns the serials of the steward's records. The serial of a record that does not
// say it comes from the name of the record. When a record cannot be read, the run cannot succeed.
func (r *stewardRevocationRun) recordedSerials(ctx context.Context) ([]string, error) {
	prefix := stewardCertificateRecordPrefix(r.stewardID)
	metas, err := r.server.listWithUnreadable(ctx, stewardCertificateSecretType, prefix)
	if err != nil {
		return nil, fmt.Errorf("list steward certificate records: %w", err)
	}
	var serials []string
	r.unreadableRecords = map[string]int{}
	for _, meta := range metas {
		serial := meta.Metadata[signingCertificateMetaSerial]
		if serial == "" {
			serial = strings.TrimPrefix(meta.Key, prefix)
		}
		if !certSerialRE.MatchString(serial) {
			r.unreadable = true
			r.server.logger.Error("A record on a steward's certificates has no serial in its content or its name",
				"steward_id", logging.SanitizeLogValue(r.stewardID), "key", logging.SanitizeLogValue(meta.Key))
			continue
		}
		serials = append(serials, serial)
		if meta.Unreadable {
			r.unreadable = true
			r.unreadableRecords[serial] = meta.Version
		}
	}
	return serials, nil
}

// replaceUnreadable replaces what this run could not read, after every known certificate is revoked:
// a record by one made from the serial in its name, and the entry by one that names no certificate.
// Once the new one is written, the next action does not meet it again. A record whose name has no
// serial stays.
func (r *stewardRevocationRun) replaceUnreadable(ctx context.Context) error {
	if !r.replaceEntry && len(r.unreadableRecords) == 0 {
		return nil
	}
	r.server.logger.Error("Records on a steward's certificates cannot be read; they are replaced",
		"steward_id", logging.SanitizeLogValue(r.stewardID),
		"records", len(r.unreadableRecords), "current_certificate_entry", r.replaceEntry)
	var errs []error
	if r.replaceEntry {
		errs = append(errs, r.server.replaceUnreadableEntry(ctx, r.stewardID))
	}
	for serial, version := range r.unreadableRecords {
		record := stewardCertificate{StewardID: r.stewardID, Serial: serial}
		errs = append(errs, r.server.replaceUnreadableRecord(ctx, record.recordRequest(), version))
	}
	return errors.Join(errs...)
}

// revokeAll revokes every known certificate and returns the current ones. The entry on the current
// certificate is read again at the end: when another node has issued a certificate meanwhile, the
// pass is repeated.
func (r *stewardRevocationRun) revokeAll(ctx context.Context) ([]string, error) {
	for range stewardRevocationPasses {
		known, newestLocal, err := r.knownSerials(ctx)
		if err != nil {
			return nil, err
		}
		if err := r.revoke(known); err != nil {
			return nil, err
		}
		entry, err := r.readEntry(ctx)
		if err != nil {
			return nil, err
		}
		if r.covers(entry) {
			return r.current(entry, newestLocal), nil
		}
	}
	return nil, errCurrentStewardCertificateContended
}

// currentStewardCertificateKnown reports whether revokeStewardCertificates would find the current
// certificate of stewardID and could read every record.
func (s *Server) currentStewardCertificateKnown(ctx context.Context, stewardID string) (bool, error) {
	run := &stewardRevocationRun{server: s, stewardID: stewardID}
	_, newestLocal, err := run.knownSerials(ctx)
	if err != nil {
		return false, err
	}
	return !run.unreadable && len(run.current(run.listedFor, newestLocal)) > 0, nil
}

// covers reports whether entry names the certificates it named before the records were listed.
// Every certificate is recorded before it is named, so a certificate that is handed out and is
// not on the list has changed the entry.
func (r *stewardRevocationRun) covers(entry currentStewardCertificate) bool {
	return entry.LastIssued == r.listedFor.LastIssued && entry.LastAccepted == r.listedFor.LastAccepted
}

// current returns the serials of the steward's current certificate, none when it is not known.
func (r *stewardRevocationRun) current(entry currentStewardCertificate, newestLocal string) []string {
	current := entry.serials()
	if len(current) == 0 && newestLocal != "" && !r.server.cfg.HA.IsClusterMode() {
		// This node is the only issuer, so its newest certificate is the current one.
		current = []string{newestLocal}
	}
	return current
}

// serials returns the known serials of the entry, each once.
func (c currentStewardCertificate) serials() []string {
	var serials []string
	if c.LastIssued != "" {
		serials = append(serials, c.LastIssued)
	}
	if c.LastAccepted != "" && c.LastAccepted != c.LastIssued {
		serials = append(serials, c.LastAccepted)
	}
	return serials
}

// knownSerials returns the serials of the steward from its entry, its records and this node's
// certificate directory, and the newest serial of the directory.
func (r *stewardRevocationRun) knownSerials(ctx context.Context) (serials []string, newestLocal string, err error) {
	entry, err := r.readEntry(ctx)
	if err != nil {
		return nil, "", err
	}
	r.listedFor = entry
	recorded, err := r.recordedSerials(ctx)
	if err != nil {
		return nil, "", err
	}
	serials = append(entry.serials(), recorded...)
	local, err := r.server.certManager.GetCertificateByCommonName(r.stewardID)
	if err != nil {
		return nil, "", fmt.Errorf("list certificates: %w", err)
	}
	for _, info := range local { // newest first
		if info.Type != cert.CertificateTypeClient || info.SerialNumber == "" {
			continue
		}
		if newestLocal == "" {
			newestLocal = info.SerialNumber
		}
		serials = append(serials, info.SerialNumber)
	}
	return serials, newestLocal, nil
}

// revoke revokes each serial that this run has not looked at and that is not revoked yet.
func (r *stewardRevocationRun) revoke(serials []string) error {
	for _, serial := range serials {
		if r.done[serial] {
			continue
		}
		revoked, err := r.server.certManager.IsRevoked(serial)
		if err != nil {
			return fmt.Errorf("read revocation of serial %s: %w", serial, err)
		}
		if revoked {
			r.result.PreviouslyRevokedSerials = append(r.result.PreviouslyRevokedSerials, serial)
		} else {
			if err := r.server.certManager.Revoke(serial); err != nil {
				return fmt.Errorf("revoke serial %s: %w", serial, err)
			}
			r.result.RevokedSerials = append(r.result.RevokedSerials, serial)
		}
		r.done[serial] = true
	}
	return nil
}
