// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package cert manager provides a high-level interface for certificate management.
//
// The Manager combines CA management, certificate storage, validation, and renewal
// into a single, easy-to-use interface for CFGMS certificate operations.
//
// Example usage:
//
//	// Initialize certificate manager
//	manager, err := cert.NewManager(&cert.ManagerConfig{
//		CAConfig: &cert.CAConfig{
//			Organization: "CFGMS",
//			Country:      "US",
//			ValidityDays: 3650,
//		},
//		StoragePath: "/etc/cfgms/certs",
//	})
//	if err != nil {
//		log.Fatal(err)
//	}
//
//	// Generate controller certificate
//	controllerCert, err := manager.GenerateServerCertificate(&cert.ServerCertConfig{
//		CommonName:   "cfgms-controller",
//		DNSNames:     []string{"localhost", "controller.local"},
//		ValidityDays: 365,
//	})
//	if err != nil {
//		log.Fatal(err)
//	}
//
//	// Generate steward certificate
//	stewardCert, err := manager.GenerateClientCertificate(&cert.ClientCertConfig{
//		CommonName:   "steward-001",
//		Organization: "CFGMS Stewards",
//		ClientID:     "steward-001",
//		ValidityDays: 365,
//	})
//	if err != nil {
//		log.Fatal(err)
//	}
package cert

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	certinterfaces "github.com/cfgis/cfgms/pkg/cert/interfaces"
	secretsinterfaces "github.com/cfgis/cfgms/pkg/secrets/interfaces"
)

// ManagerConfig contains configuration for the certificate manager
type ManagerConfig struct {
	// CA configuration (required for new CAs)
	CAConfig *CAConfig

	// StoragePath is the parent directory that contains (or will contain) the "ca/"
	// subdirectory where CA cert and key files live.  NewManager always derives the
	// real CA directory as filepath.Join(StoragePath, "ca"), so callers must pass the
	// parent of the configured CA path — not the CA path itself.  For example, if
	// certificate.ca_path is "/var/lib/cfgms/certs/ca", StoragePath must be
	// "/var/lib/cfgms/certs" (i.e. filepath.Dir(caPath)).
	StoragePath string

	// Whether to load existing CA or create new one
	LoadExistingCA bool

	// Automatic renewal settings
	EnableAutoRenewal    bool
	RenewalThresholdDays int

	// RevocationStore, if non-nil, overrides the default node-local
	// file-backed revocation store. Pass a cluster-visible implementation
	// (pkg/storage/providers/database) when the controller runs clustered
	// (pkg/ha.Config.IsClusterMode()); leaving this nil preserves today's
	// single-node file behavior exactly (Issue #3852 AC2).
	RevocationStore certinterfaces.RevocationStore

	// SigningCursorStore, if non-nil, overrides the default node-local
	// file-backed signing-cursor store. Same clustered-vs-single-node
	// selection as RevocationStore.
	SigningCursorStore certinterfaces.SigningCursorStore

	// SigningKeyStore, if non-nil, makes this a cluster-mode signing identity:
	// the config-signing certificate and key live in the shared store, keyed by
	// serial, and every node signs with the certificate the shared cursor names.
	// Nil preserves the node-local, file-backed signing path exactly. It requires
	// a cluster-visible SigningCursorStore; the two together define the identity.
	SigningKeyStore certinterfaces.SigningKeyStore
}

// Manager provides high-level certificate management functionality
type Manager struct {
	ca         *CA
	store      *FileStore
	validator  *Validator
	renewer    *Renewer
	config     *ManagerConfig
	revocation certinterfaces.RevocationStore
	cursor     certinterfaces.SigningCursorStore
	rotateMu   sync.Mutex // serialises RotateSigningCertificate calls

	// signingKeys is config.SigningKeyStore; nil outside cluster mode.
	signingKeys certinterfaces.SigningKeyStore
	// signingCache memoises the resolved shared signing identity for
	// signingResolveCacheTTL so per-command signing issues no cursor query or
	// vault read.
	signingCacheMu sync.Mutex
	signingCache   *cachedSigningIdentity
	// closer releases a resource the Manager's owner opened on its behalf (the
	// vault connection the SigningKeyStore reads through). Set by AttachCloser.
	closer    io.Closer
	closeOnce sync.Once
	// signingCacheTTLOverride replaces signingResolveCacheTTL in tests.
	signingCacheTTLOverride *time.Duration
	// signingCacheNowOverride replaces time.Now for signing-cache expiry in
	// tests, so cache-bound behaviour does not depend on how long unrelated
	// work (key generation under -race) takes on the wall clock.
	signingCacheNowOverride func() time.Time
	// migrationAudit receives signing-identity migration events (import, refusal,
	// promotion, local-key removal). Set by SetSigningMigrationAuditSink.
	migrationAuditMu sync.RWMutex
	migrationAudit   SigningMigrationAuditSink
	// migrationRefused remembers refusals already reported so a certificate that
	// stays invalid is logged and audited once per process, not on every pass.
	migrationRefused sync.Map
}

// resolveRevocationStore returns config.RevocationStore if set, otherwise
// the default node-local file-backed store rooted at config.StoragePath.
func resolveRevocationStore(config *ManagerConfig) (certinterfaces.RevocationStore, error) {
	if config.RevocationStore != nil {
		return config.RevocationStore, nil
	}
	return NewFileRevocationStore(config.StoragePath)
}

// resolveSigningCursorStore returns config.SigningCursorStore if set,
// otherwise the default node-local file-backed store rooted at
// config.StoragePath.
func resolveSigningCursorStore(config *ManagerConfig) (certinterfaces.SigningCursorStore, error) {
	if config.SigningCursorStore != nil {
		return config.SigningCursorStore, nil
	}
	return NewFileSigningCursorStore(config.StoragePath)
}

// NewManager creates a new certificate manager
func NewManager(config *ManagerConfig) (*Manager, error) {
	if config == nil {
		return nil, fmt.Errorf("manager config is required")
	}

	if config.StoragePath == "" {
		return nil, fmt.Errorf("storage path is required")
	}

	// Set defaults
	if config.RenewalThresholdDays == 0 {
		config.RenewalThresholdDays = 30
	}

	// Initialize certificate store
	store, err := NewFileStore(config.StoragePath)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize certificate store: %w", err)
	}

	// Initialize CA
	var ca *CA
	if config.LoadExistingCA {
		// Try to load existing CA
		ca = &CA{}
		caPath := filepath.Join(config.StoragePath, "ca")
		if err := ca.LoadCA(caPath); err != nil {
			return nil, fmt.Errorf("failed to load existing CA: %w", err)
		}
	} else {
		// Create new CA
		if config.CAConfig == nil {
			return nil, fmt.Errorf("CA config is required for new CA creation")
		}

		// Set storage path for CA
		config.CAConfig.StoragePath = filepath.Join(config.StoragePath, "ca")

		ca, err = NewCA(config.CAConfig)
		if err != nil {
			return nil, fmt.Errorf("failed to create CA: %w", err)
		}

		if err := ca.Initialize(config.CAConfig); err != nil {
			return nil, fmt.Errorf("failed to initialize CA: %w", err)
		}
	}

	// Initialize validator
	caCert := ca.certificate
	validator := NewValidator(caCert)

	// Initialize renewer
	renewer := newManagerRenewer(config, ca, store, validator)

	// Initialize revocation and signing-cursor stores (reads existing state if
	// present, empty/nil state if not — or a cluster-visible override).
	revStore, err := resolveRevocationStore(config)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize revocation store: %w", err)
	}
	cursorStore, err := resolveSigningCursorStore(config)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize signing cursor store: %w", err)
	}

	manager := &Manager{
		ca:          ca,
		store:       store,
		validator:   validator,
		renewer:     renewer,
		config:      config,
		revocation:  revStore,
		cursor:      cursorStore,
		signingKeys: config.SigningKeyStore,
	}

	// Store the CA certificate in the certificate store for easy retrieval. Reads
	// ca.certificate directly rather than calling ca.GetCACertificate(): once that
	// method means "the ultimate trust root" (see its doc comment), pairing its PEM
	// with this CA's own metadata (CommonName, SerialNumber, Fingerprint) would be
	// self-contradictory for an imported intermediate. This block only ever runs on
	// fresh generation (!config.LoadExistingCA), so it is byte-identical to today's
	// behavior for the self-generated-root case this always was.
	if !config.LoadExistingCA {
		caInfo, err := ca.GetCAInfo()
		if err == nil {
			caCertPEM := pem.EncodeToMemory(&pem.Block{
				Type:  "CERTIFICATE",
				Bytes: ca.certificate.Raw,
			})
			// Create a Certificate object for the CA
			caCertificate := &Certificate{
				Type:           CertificateTypeCA,
				CommonName:     caInfo.CommonName,
				SerialNumber:   caInfo.SerialNumber,
				CreatedAt:      caInfo.CreatedAt,
				ExpiresAt:      caInfo.ExpiresAt,
				IsValid:        caInfo.IsValid,
				CertificatePEM: caCertPEM,
				Fingerprint:    caInfo.Fingerprint,
				Issuer:         "Self-signed CA",
			}

			// Store the CA certificate (ignore errors as this is for convenience)
			_ = store.StoreCertificate(caCertificate)
		}
	}

	return manager, nil
}

// GetCACertificate returns the CA certificate in PEM format
func (m *Manager) GetCACertificate() ([]byte, error) {
	return m.ca.GetCACertificate()
}

// GetCAInfo returns information about the CA
func (m *Manager) GetCAInfo() (*CertificateInfo, error) {
	return m.ca.GetCAInfo()
}

// GenerateServerCertificate creates a new server certificate
func (m *Manager) GenerateServerCertificate(config *ServerCertConfig) (*Certificate, error) {
	cert, err := m.ca.GenerateServerCertificate(config)
	if err != nil {
		return nil, err
	}

	// Store the certificate
	if err := m.store.StoreCertificate(cert); err != nil {
		return nil, fmt.Errorf("failed to store server certificate: %w", err)
	}

	return cert, nil
}

// GenerateClientCertificate creates a new client certificate
func (m *Manager) GenerateClientCertificate(config *ClientCertConfig) (*Certificate, error) {
	cert, err := m.ca.GenerateClientCertificate(config)
	if err != nil {
		return nil, err
	}

	// Store the certificate
	if err := m.store.StoreCertificate(cert); err != nil {
		return nil, fmt.Errorf("failed to store client certificate: %w", err)
	}

	return cert, nil
}

// GenerateUnstoredClientCertificate is GenerateClientCertificate for a certificate that
// its caller makes again at each start: the certificate and its key are only returned,
// and are not written to the certificate store.
func (m *Manager) GenerateUnstoredClientCertificate(config *ClientCertConfig) (*Certificate, error) {
	return m.ca.GenerateClientCertificate(config)
}

// IsSigningCA reports whether c is a certificate of the CA that signs what this Manager
// issues. It compares the public key: with an imported intermediate that is the key of
// the intermediate, not of the root that GetCACertificate returns. A nil Manager has no
// signing CA.
func (m *Manager) IsSigningCA(c *x509.Certificate) bool {
	return m != nil && m.ca.IsSigningCA(c)
}

// SignClientCertificateRequest signs a caller-supplied public key into a client
// certificate and stores it. The CA never generates or sees a private key for this
// credential, so the stored Certificate.PrivateKeyPEM is empty and FileStore never
// writes a key.pem for it.
func (m *Manager) SignClientCertificateRequest(pubKey crypto.PublicKey, config *ClientCertConfig) (*Certificate, error) {
	cert, err := m.ca.SignClientCertificateRequest(pubKey, config)
	if err != nil {
		return nil, err
	}

	// Store the certificate
	if err := m.store.StoreCertificate(cert); err != nil {
		return nil, fmt.Errorf("failed to store client certificate: %w", err)
	}

	return cert, nil
}

// SignSubordinateCA signs a caller-supplied public key into a subordinate
// (intermediate) CA certificate and stores it. The CA never generates or sees
// a private key for this credential, so the stored Certificate.PrivateKeyPEM
// is empty and FileStore never writes a key.pem for it.
func (m *Manager) SignSubordinateCA(pubKey crypto.PublicKey, config *SubordinateCAConfig) (*Certificate, error) {
	cert, err := m.ca.SignSubordinateCA(pubKey, config)
	if err != nil {
		return nil, err
	}

	// Store the certificate
	if err := m.store.StoreCertificate(cert); err != nil {
		return nil, fmt.Errorf("failed to store subordinate CA certificate: %w", err)
	}

	return cert, nil
}

// ImportSubordinateCA replaces this Manager's active CA identity with an
// externally-issued intermediate CA certificate, private key, and issuer chain
// (see CA.ImportSubordinateCA), then refreshes the validator/renewer that were
// built against the previous CA certificate and rewrites the local ca.crt —
// public certificate only, mirroring NewManagerFromSecretStore's identical
// constraint that a cluster-mode CA private key never touches local disk.
func (m *Manager) ImportSubordinateCA(certPEM, keyPEM, issuerChainPEM []byte) error {
	if err := m.ca.ImportSubordinateCA(certPEM, keyPEM, issuerChainPEM); err != nil {
		return fmt.Errorf("failed to import subordinate CA: %w", err)
	}

	m.validator = NewValidator(m.ca.certificate)
	m.renewer = newManagerRenewer(m.config, m.ca, m.store, m.validator)

	caDir := filepath.Join(m.config.StoragePath, "ca")
	if err := os.MkdirAll(caDir, 0700); err != nil {
		return fmt.Errorf("failed to create CA directory: %w", err)
	}
	caCertPEM, err := m.ca.GetCACertificate()
	if err != nil {
		return fmt.Errorf("failed to get CA certificate: %w", err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "ca.crt"), caCertPEM, 0600); err != nil {
		return fmt.Errorf("failed to write CA certificate to disk: %w", err)
	}

	return nil
}

// NewManagerFromImportedCA builds a cluster-mode Manager whose active CA
// identity is an externally-issued regional intermediate (ADR-032 Decision 2),
// then publishes the cert, key, and issuer chain to the given SecretStore via
// StoreImportedCAToSecretStore, so every cluster node that imports the same
// external material converges on the same vault-held identity — including the
// chain, without which a peer loading from the vault would pin the intermediate
// as the fleet root. Like NewManagerFromSecretStore, the private key is never
// written to local disk — only the public ca.crt is.
//
// This path runs on every process start, not only at --init, so it never
// replaces a different identity already published at the key path: importing
// material that does not match what the vault holds fails closed rather than
// silently re-rooting the fleet. See StoreImportedCAToSecretStore.
//
// This is the cluster-mode entry point for importing an offline-root-issued
// intermediate. Use NewManagerFromSecretStore for the self-generated-root path.
func NewManagerFromImportedCA(ctx context.Context, store secretsinterfaces.SecretStore, tenantID, keyPath string, config *ManagerConfig, certPEM, keyPEM, issuerChainPEM []byte) (*Manager, error) {
	if store == nil {
		return nil, fmt.Errorf("secret store is required")
	}
	if tenantID == "" || keyPath == "" {
		return nil, fmt.Errorf("tenantID and keyPath are required")
	}
	if config == nil {
		return nil, fmt.Errorf("manager config is required")
	}
	if config.StoragePath == "" {
		return nil, fmt.Errorf("storage path is required")
	}
	if config.RenewalThresholdDays == 0 {
		config.RenewalThresholdDays = 30
	}

	fileStore, err := NewFileStore(config.StoragePath)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize certificate store: %w", err)
	}

	revStore, err := resolveRevocationStore(config)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize revocation store: %w", err)
	}
	cursorStore, err := resolveSigningCursorStore(config)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize signing cursor store: %w", err)
	}

	m := &Manager{
		ca:          &CA{},
		store:       fileStore,
		config:      config,
		revocation:  revStore,
		cursor:      cursorStore,
		signingKeys: config.SigningKeyStore,
	}

	if err := m.ImportSubordinateCA(certPEM, keyPEM, issuerChainPEM); err != nil {
		return nil, err
	}

	if err := m.ca.StoreImportedCAToSecretStore(ctx, store, tenantID, keyPath); err != nil {
		return nil, fmt.Errorf("failed to store imported CA in secret store: %w", err)
	}

	return m, nil
}

// GenerateSigningCertificate creates a config signing certificate and stores it
func (m *Manager) GenerateSigningCertificate(config *SigningCertConfig) (*Certificate, error) {
	if m.signingKeys != nil {
		// Would write the signing private key to node-local disk and name a
		// serial the other nodes cannot resolve.
		return nil, fmt.Errorf("%w: signing certificates are provisioned through the shared signing identity", certinterfaces.ErrSigningMigrationPending)
	}
	cert, err := m.ca.GenerateSigningCertificate(config)
	if err != nil {
		return nil, err
	}

	if err := m.store.StoreCertificate(cert); err != nil {
		return nil, fmt.Errorf("failed to store signing certificate: %w", err)
	}

	return cert, nil
}

// GenerateInternalServerCertificate creates an internal mTLS server certificate and stores it
func (m *Manager) GenerateInternalServerCertificate(config *ServerCertConfig) (*Certificate, error) {
	cert, err := m.ca.GenerateInternalServerCertificate(config)
	if err != nil {
		return nil, err
	}

	if err := m.store.StoreCertificate(cert); err != nil {
		return nil, fmt.Errorf("failed to store internal server certificate: %w", err)
	}

	return cert, nil
}

// InternalServerSANCoverage reports how the current InternalServer certificate
// relates to a requested SAN set.
type InternalServerSANCoverage struct {
	// HasCurrent is false when no valid InternalServer certificate exists.
	HasCurrent bool
	// MissingDNSNames are requested DNS names the current certificate lacks.
	MissingDNSNames []string
	// MissingIPAddresses are requested IP addresses the current certificate lacks.
	MissingIPAddresses []string
}

// Covered reports whether a current certificate exists and covers every
// requested SAN.
func (c InternalServerSANCoverage) Covered() bool {
	return c.HasCurrent && len(c.MissingDNSNames) == 0 && len(c.MissingIPAddresses) == 0
}

// defaultInternalServerCertConfig is the config used when a caller supplies none.
func defaultInternalServerCertConfig() *ServerCertConfig {
	return &ServerCertConfig{
		CommonName:   "cfgms-internal",
		DNSNames:     []string{"localhost", "cfgms-internal"},
		IPAddresses:  []string{"127.0.0.1"},
		ValidityDays: 365,
	}
}

// InternalServerSANCoverage evaluates the certificate the transport serves (the
// newest valid InternalServer certificate, the one GetCurrentCertForPurpose
// returns) against the DNS names and IP addresses in internalCfg. A nil
// internalCfg uses the defaults. DNS names compare case-insensitively and IP
// addresses with net.IP.Equal. Only requested SANs missing from the certificate
// are reported; extra SANs on the certificate are not a gap.
func (m *Manager) InternalServerSANCoverage(internalCfg *ServerCertConfig) (InternalServerSANCoverage, error) {
	if internalCfg == nil {
		internalCfg = defaultInternalServerCertConfig()
	}
	current, err := m.GetCurrentCertForPurpose(PurposeTransport)
	if err != nil {
		// No valid InternalServer certificate: nothing covers the request.
		return InternalServerSANCoverage{
			MissingDNSNames:    append([]string(nil), internalCfg.DNSNames...),
			MissingIPAddresses: append([]string(nil), internalCfg.IPAddresses...),
		}, nil
	}
	parsed, err := ParseCertificateFromPEM(current.CertificatePEM)
	if err != nil {
		return InternalServerSANCoverage{}, fmt.Errorf("failed to parse current internal server certificate: %w", err)
	}

	return InternalServerSANCoverage{
		HasCurrent:         true,
		MissingDNSNames:    missingDNSNames(internalCfg.DNSNames, parsed.DNSNames),
		MissingIPAddresses: missingIPAddresses(internalCfg.IPAddresses, parsed.IPAddresses),
	}, nil
}

// missingDNSNames returns the wanted names absent from have, comparing
// case-insensitively.
func missingDNSNames(wanted, have []string) []string {
	var missing []string
	for _, want := range wanted {
		found := false
		for _, h := range have {
			if strings.EqualFold(want, h) {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, want)
		}
	}
	return missing
}

// missingIPAddresses returns the wanted addresses absent from have, comparing
// with net.IP.Equal. Unparseable addresses are dropped at issuance, so they can
// never be covered; skipping them avoids a reissue loop.
func missingIPAddresses(wanted []string, have []net.IP) []string {
	var missing []string
	for _, want := range wanted {
		ip := net.ParseIP(want)
		if ip == nil {
			continue
		}
		found := false
		for _, h := range have {
			if ip.Equal(h) {
				found = true
				break
			}
		}
		if !found {
			missing = append(missing, want)
		}
	}
	return missing
}

// EnsureInternalServerCertificate generates the internal mTLS server
// certificate if none exists, and reissues it when the current (newest valid)
// certificate does not cover every DNS name and IP address in internalCfg.
// Idempotent: a certificate that covers the request is left alone, and extra
// SANs on the existing certificate never trigger a reissue. A reissue keeps
// the superseded certificate in the store; the new one is the one
// GetCurrentCertForPurpose returns. A nil internalCfg uses the defaults.
func (m *Manager) EnsureInternalServerCertificate(internalCfg *ServerCertConfig) error {
	if internalCfg == nil {
		internalCfg = defaultInternalServerCertConfig()
	}
	coverage, err := m.InternalServerSANCoverage(internalCfg)
	if err != nil {
		return fmt.Errorf("failed to check internal server certificate SAN coverage: %w", err)
	}
	if coverage.Covered() {
		return nil
	}
	if err := m.issueInternalServerCertificateAsNewest(internalCfg); err != nil {
		return fmt.Errorf("failed to generate internal server certificate: %w", err)
	}
	return nil
}

// issueInternalServerCertificateAsNewest issues and stores an InternalServer
// certificate that deterministically sorts newest in the store. The store orders
// by CreatedAt (the certificate NotBefore, backdated for clock skew), so two
// certificates issued close together could otherwise tie or invert; the stored
// CreatedAt is raised just past the newest existing InternalServer certificate.
func (m *Manager) issueInternalServerCertificateAsNewest(internalCfg *ServerCertConfig) error {
	existing, err := m.store.getCertificatesByType(CertificateTypeInternalServer)
	if err != nil {
		return fmt.Errorf("failed to list internal server certificates: %w", err)
	}
	cert, err := m.ca.GenerateInternalServerCertificate(internalCfg)
	if err != nil {
		return err
	}
	if len(existing) > 0 && !cert.CreatedAt.After(existing[0].CreatedAt) {
		cert.CreatedAt = existing[0].CreatedAt.Add(time.Nanosecond)
	}
	if err := m.store.StoreCertificate(cert); err != nil {
		return fmt.Errorf("failed to store internal server certificate: %w", err)
	}
	return nil
}

// EnsureSeparatedCertificates generates missing separated-mode certificates.
// Idempotent: safe to call on every startup. Only generates certs that don't exist yet.
func (m *Manager) EnsureSeparatedCertificates(internalCfg *ServerCertConfig, signingCfg *SigningCertConfig) error {
	if err := m.EnsureInternalServerCertificate(internalCfg); err != nil {
		return err
	}

	// A shared signing identity is bootstrapped through the key store, never
	// generated into the node-local store.
	if m.signingKeys != nil {
		return m.EnsureSigningCertificate(signingCfg)
	}

	// Check for existing config signing certificate
	signingCerts, err := m.store.getCertificatesByType(CertificateTypeConfigSigning)
	if err != nil {
		return fmt.Errorf("failed to check for config signing certificates: %w", err)
	}

	if len(signingCerts) == 0 {
		if signingCfg == nil {
			signingCfg = &SigningCertConfig{
				CommonName:   "cfgms-config-signer",
				ValidityDays: 1095,
				KeySize:      4096,
			}
		}
		if _, err := m.GenerateSigningCertificate(signingCfg); err != nil {
			return fmt.Errorf("failed to generate config signing certificate: %w", err)
		}
	}

	return nil
}

// EnsureSigningCertificate generates a dedicated config-signing certificate if
// none exists yet. Idempotent: safe to call on every controller startup.
//
// The config signer must remain STABLE across controller restarts. A steward
// caches the controller's signing certificate at registration (and restores it
// from disk on a cert-reuse reconnect) and rejects any command or config signed
// by a different key. A dedicated, persisted config-signing certificate gives
// the controller a durable signing identity — unlike the gRPC server
// certificate, which may be regenerated per boot. When signingCfg is nil, a
// default 1095-day RSA-4096 signing certificate is generated.
func (m *Manager) EnsureSigningCertificate(signingCfg *SigningCertConfig) error {
	if m.signingKeys != nil {
		return m.ensureClusterSigningIdentity(signingCfg)
	}
	signingCerts, err := m.store.getCertificatesByType(CertificateTypeConfigSigning)
	if err != nil {
		return fmt.Errorf("failed to check for config signing certificates: %w", err)
	}
	if len(signingCerts) > 0 {
		return nil
	}

	if signingCfg == nil {
		signingCfg = &SigningCertConfig{
			CommonName:   "cfgms-config-signer",
			ValidityDays: 1095,
			KeySize:      4096,
		}
	}
	if _, err := m.GenerateSigningCertificate(signingCfg); err != nil {
		return fmt.Errorf("failed to generate config signing certificate: %w", err)
	}
	return nil
}

// RotateSigningCertificate generates a new ConfigSigning certificate and atomically
// transitions the lifecycle cursor, making the new cert active and keeping the old
// one valid for the overlap window so in-flight verifications are not disrupted.
//
// Returns an error if a rotation is already in progress (RotatingSerial is set and
// still within the overlap window). Concurrent callers are serialised; the second
// caller will fail with "rotation already in progress" once the first completes.
func (m *Manager) RotateSigningCertificate(overlapWindowDays int) (*Certificate, error) {
	return m.rotateSigningCertificate(overlapWindowDays, false)
}

// ForceRotateSigningCertificate behaves like RotateSigningCertificate but bypasses
// the in-progress guard. Used by operator-initiated rotations to recover when the
// previous overlap window has not yet expired but a fresh rotation is required.
// The in-progress RotatingSerial in the cursor is cleared atomically before the
// new cert is generated and the cursor is re-transitioned.
func (m *Manager) ForceRotateSigningCertificate(overlapWindowDays int) (*Certificate, error) {
	return m.rotateSigningCertificate(overlapWindowDays, true)
}

func (m *Manager) rotateSigningCertificate(overlapWindowDays int, force bool) (*Certificate, error) {
	m.rotateMu.Lock()
	defer m.rotateMu.Unlock()
	ctx := context.Background()

	if m.signingKeys != nil {
		return m.rotateClusterSigningCertificate(ctx, overlapWindowDays, force)
	}

	if !force {
		if err := m.checkRotationNotInProgress(ctx); err != nil {
			return nil, err
		}
	}

	// Before the new cert exists, so "current" still names the cert being replaced.
	if err := m.seedSigningCursor(ctx); err != nil {
		return nil, err
	}

	newCert, err := m.ca.GenerateSigningCertificate(&SigningCertConfig{
		CommonName:   "cfgms-config-signer",
		ValidityDays: 1095,
		KeySize:      4096,
	})
	if err != nil {
		return nil, fmt.Errorf("generate signing certificate: %w", err)
	}

	if err := m.store.StoreCertificate(newCert); err != nil {
		return nil, fmt.Errorf("store signing certificate: %w", err)
	}

	if _, err := m.cursor.TransitionCursor(ctx, newCert.SerialNumber, overlapWindowDays, force); err != nil {
		return nil, fmt.Errorf("transition signing cursor: %w", err)
	}

	return newCert, nil
}

// checkRotationNotInProgress fails fast, before a certificate is generated, when
// a rotation's overlap window is still open. This is an optimization, not the
// authority: TransitionCursor re-evaluates the same guard atomically against the
// store (cluster-wide when the store is cluster-visible), so a race with a
// concurrent rotation on another node is still caught correctly even though this
// pre-check is not itself atomic.
func (m *Manager) checkRotationNotInProgress(ctx context.Context) error {
	cursor, err := m.cursor.LoadCursor(ctx)
	if err != nil {
		return fmt.Errorf("load signing cursor: %w", err)
	}
	if cursor != nil && cursor.RotatingSerial != "" {
		overlapDuration := time.Duration(cursor.OverlapWindowDays) * 24 * time.Hour
		if time.Since(cursor.RotatedAt) < overlapDuration {
			return fmt.Errorf(
				"%w: rotating serial %q is still within %d-day overlap window (rotated %s ago)",
				ErrSigningRotationInProgress,
				cursor.RotatingSerial,
				cursor.OverlapWindowDays,
				time.Since(cursor.RotatedAt).Truncate(time.Second),
			)
		}
	}
	return nil
}

// seedSigningCursor records the controller's current signing cert in the cursor
// when no rotation has written it yet. The cursor is written only by rotation,
// and a transition records the cursor's previous current serial as rotating, so
// without the seed the first rotation would not record the cert it replaces —
// the cert stewards trust — and the on-connect push to a steward that missed
// the rotation would be signed with a key that steward rejects (Issue #4686).
// A controller with no signing cert yet has nothing to retain.
func (m *Manager) seedSigningCursor(ctx context.Context) error {
	cursor, err := m.cursor.LoadCursor(ctx)
	if err != nil {
		return fmt.Errorf("load signing cursor: %w", err)
	}
	if cursor != nil && cursor.CurrentSerial != "" {
		return nil
	}
	valid, err := m.GetAllValidCertificatesForPurpose(PurposeSigning)
	if err != nil {
		return fmt.Errorf("list signing certificates to seed cursor: %w", err)
	}
	if len(valid) == 0 {
		return nil
	}
	// A rotation that cannot name the cert it replaces must not proceed: it
	// would strand every steward offline during it.
	current, err := m.GetCurrentCertForPurpose(PurposeSigning)
	if err != nil {
		return fmt.Errorf("resolve current signing certificate to seed cursor: %w", err)
	}
	if _, err := m.cursor.TransitionCursor(ctx, current.SerialNumber, 0, false); err != nil {
		return fmt.Errorf("seed signing cursor with current serial: %w", err)
	}
	return nil
}

// purposeToType maps a CertificatePurpose to its underlying CertificateType.
func purposeToType(p CertificatePurpose) (CertificateType, error) {
	switch p {
	case PurposeTransport:
		return CertificateTypeInternalServer, nil
	case PurposeAPI:
		return CertificateTypePublicAPI, nil
	case PurposeSigning:
		return CertificateTypeConfigSigning, nil
	case PurposeClient:
		return CertificateTypeClient, nil
	default:
		return 0, fmt.Errorf("unknown certificate purpose: %d", p)
	}
}

// GetCurrentCertForPurpose returns the current (newest valid) certificate for the
// given purpose. Returns an error if no valid certificate exists. Presentation and
// signing paths use this method; verification/trust paths use
// GetAllValidCertificatesForPurpose instead.
func (m *Manager) GetCurrentCertForPurpose(purpose CertificatePurpose) (*Certificate, error) {
	if purpose == PurposeSigning && m.signingKeys != nil {
		return m.currentClusterSigningCert(context.Background())
	}
	certType, err := purposeToType(purpose)
	if err != nil {
		return nil, err
	}

	certs, err := m.store.getCertificatesByType(certType)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve certificates for purpose %s: %w", purpose, err)
	}

	// getCertificatesByType returns newest-first; return the first valid one.
	for _, info := range certs {
		if info.IsValid {
			c, cerr := m.store.GetCertificate(info.SerialNumber)
			if cerr != nil {
				continue
			}
			return c, nil
		}
	}

	return nil, fmt.Errorf("no valid certificate found for purpose %s", purpose)
}

// GetAllValidCertificatesForPurpose returns all currently valid certificates for
// the given purpose, newest first. Verification and trust paths use this method
// to accept all valid certs during rotation overlap windows.
func (m *Manager) GetAllValidCertificatesForPurpose(purpose CertificatePurpose) ([]*CertificateInfo, error) {
	certType, err := purposeToType(purpose)
	if err != nil {
		return nil, err
	}

	certs, err := m.store.getCertificatesByType(certType)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve certificates for purpose %s: %w", purpose, err)
	}

	var valid []*CertificateInfo
	for _, info := range certs {
		if info.IsValid {
			valid = append(valid, info)
		}
	}
	return valid, nil
}

// CheckForLegacyCertificates returns an error if the certificate store contains
// any certificates with the removed unified-mode type (integer value 1, formerly
// CertificateTypeServer). Their presence indicates a pre-migration deployment.
// See docs/security/certificate-architecture.md#migrating-from-unified-mode.
func (m *Manager) CheckForLegacyCertificates() error {
	const legacyServerType = CertificateType(1)
	legacy, err := m.store.getCertificatesByType(legacyServerType)
	if err != nil {
		return fmt.Errorf("failed to scan for legacy certificates: %w", err)
	}
	if len(legacy) > 0 {
		return fmt.Errorf(
			"startup blocked: found %d legacy unified-mode certificate(s) (type=1, "+
				"formerly CertificateTypeServer) in the certificate store; "+
				"this deployment predates the separated-architecture requirement; "+
				"wipe the certificate store and re-run 'controller --init'; "+
				"see docs/security/certificate-architecture.md#migrating-from-unified-mode",
			len(legacy),
		)
	}
	return nil
}

// GetSigningCertificate returns the current config signing certificate PEM (public only)
func (m *Manager) GetSigningCertificate() ([]byte, error) {
	c, err := m.GetCurrentCertForPurpose(PurposeSigning)
	if err != nil {
		return nil, fmt.Errorf("no config signing certificate found: %w", err)
	}
	if len(c.CertificatePEM) == 0 {
		return nil, fmt.Errorf("signing certificate PEM data is empty")
	}
	return c.CertificatePEM, nil
}

// GetCertificate retrieves a certificate by serial number
func (m *Manager) GetCertificate(serialNumber string) (*Certificate, error) {
	return m.store.GetCertificate(serialNumber)
}

// ListCertificates returns all certificates
func (m *Manager) ListCertificates() ([]*CertificateInfo, error) {
	return m.store.ListCertificates()
}

// GetCertificateByCommonName retrieves certificates by common name
func (m *Manager) GetCertificateByCommonName(commonName string) ([]*CertificateInfo, error) {
	return m.store.GetCertificateByCommonName(commonName)
}

// ValidateCertificate validates a certificate
func (m *Manager) ValidateCertificate(certPEM []byte) (*ValidationResult, error) {
	return m.validator.ValidateCertificateFile(certPEM)
}

// GetExpiringCertificates returns certificates expiring within the specified days
func (m *Manager) GetExpiringCertificates(withinDays int) ([]*CertificateInfo, error) {
	if withinDays <= 0 {
		withinDays = m.config.RenewalThresholdDays
	}

	return m.store.GetExpiringCertificates(withinDays)
}

// GetRenewalCandidates returns certificates that need renewal
func (m *Manager) GetRenewalCandidates(withinDays int) ([]*RenewalInfo, error) {
	if withinDays <= 0 {
		withinDays = m.config.RenewalThresholdDays
	}

	return m.renewer.GetRenewalCandidates(withinDays)
}

// RenewCertificate renews a certificate
func (m *Manager) RenewCertificate(serialNumber string, config interface{}) (*Certificate, error) {
	return m.renewer.RenewCertificate(serialNumber, config)
}

// AutoRenewCertificates automatically renews expiring certificates
func (m *Manager) AutoRenewCertificates(withinDays int) ([]*Certificate, error) {
	if withinDays <= 0 {
		withinDays = m.config.RenewalThresholdDays
	}

	if !m.config.EnableAutoRenewal {
		return nil, fmt.Errorf("automatic renewal is disabled")
	}

	return m.renewer.AutoRenewCertificates(withinDays)
}

// DeleteCertificate removes a certificate from storage
func (m *Manager) DeleteCertificate(serialNumber string) error {
	return m.store.DeleteCertificate(serialNumber)
}

// SaveCertificateFiles saves a certificate and its private key to files
func (m *Manager) SaveCertificateFiles(serialNumber, certPath, keyPath string) error {
	cert, err := m.store.GetCertificate(serialNumber)
	if err != nil {
		return fmt.Errorf("failed to get certificate: %w", err)
	}

	return SaveCertificateToFile(cert, certPath, keyPath)
}

// ImportCertificate imports an existing certificate into storage
func (m *Manager) ImportCertificate(certPEM, keyPEM []byte, certType CertificateType) (*Certificate, error) {
	// Parse the certificate to extract information
	x509Cert, err := ParseCertificateFromPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	// Validate the key pair if private key is provided
	if keyPEM != nil {
		if err := ValidateKeyPair(certPEM, keyPEM); err != nil {
			return nil, fmt.Errorf("certificate and key do not match: %w", err)
		}
	}

	// Create certificate object
	cert := &Certificate{
		Type:           certType,
		CommonName:     x509Cert.Subject.CommonName,
		SerialNumber:   x509Cert.SerialNumber.String(),
		CreatedAt:      x509Cert.NotBefore,
		ExpiresAt:      x509Cert.NotAfter,
		IsValid:        !IsCertificateExpired(x509Cert),
		CertificatePEM: certPEM,
		PrivateKeyPEM:  keyPEM,
		Fingerprint:    func() string { h := sha256.Sum256(x509Cert.Raw); return hex.EncodeToString(h[:]) }(),
		Issuer:         x509Cert.Issuer.CommonName,
	}

	// Store the certificate
	if err := m.store.StoreCertificate(cert); err != nil {
		return nil, fmt.Errorf("failed to store imported certificate: %w", err)
	}

	return cert, nil
}

// ExportCertificate exports a certificate and optionally its private key. When
// includeChain is true and the certificate carries a non-empty IssuerChainPEM
// (only possible when it was issued by an intermediate CA), the chain is appended
// to certPEM after the leaf.
func (m *Manager) ExportCertificate(serialNumber string, includePrivateKey, includeChain bool) (certPEM []byte, keyPEM []byte, err error) {
	if m.signingKeys != nil {
		if certPEM, keyPEM, handled, err := m.exportSharedSigningCertificate(serialNumber, includePrivateKey, includeChain); handled {
			return certPEM, keyPEM, err
		}
	}
	cert, err := m.store.GetCertificate(serialNumber)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get certificate: %w", err)
	}

	certPEM = cert.CertificatePEM
	if includeChain {
		certPEM = cert.ChainPEM()
	}

	if includePrivateKey && cert.PrivateKeyPEM != nil {
		keyPEM = cert.PrivateKeyPEM
	}

	return certPEM, keyPEM, nil
}

// GetManagerStats returns statistics about the certificate manager
func (m *Manager) GetManagerStats() (*ManagerStats, error) {
	allCerts, err := m.store.ListCertificates()
	if err != nil {
		return nil, fmt.Errorf("failed to list certificates: %w", err)
	}

	expiringCerts, err := m.store.GetExpiringCertificates(m.config.RenewalThresholdDays)
	if err != nil {
		return nil, fmt.Errorf("failed to get expiring certificates: %w", err)
	}

	renewalCandidates, err := m.renewer.GetRenewalCandidates(m.config.RenewalThresholdDays)
	if err != nil {
		return nil, fmt.Errorf("failed to get renewal candidates: %w", err)
	}

	stats := &ManagerStats{
		TotalCertificates:    len(allCerts),
		ExpiringCertificates: len(expiringCerts),
		RenewalCandidates:    len(renewalCandidates),
		CertificatesByType:   make(map[CertificateType]int),
	}

	// Count certificates by type
	for _, cert := range allCerts {
		stats.CertificatesByType[cert.Type]++
	}

	// Get CA information
	if caInfo, err := m.ca.GetCAInfo(); err == nil {
		stats.CAInfo = caInfo
	}

	return stats, nil
}

// ManagerStats provides statistics about the certificate manager
type ManagerStats struct {
	TotalCertificates    int
	ExpiringCertificates int
	RenewalCandidates    int
	CertificatesByType   map[CertificateType]int
	CAInfo               *CertificateInfo
}

// GetClientCertificate returns the latest steward client certificate for TLS handshakes.
// Each call reads the current certificate from the store so cert rotations are picked
// up automatically — no explicit notification needed.
func (m *Manager) GetClientCertificate(_ context.Context) (*tls.Certificate, error) {
	clientCerts, err := m.store.getCertificatesByType(CertificateTypeClient)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve client certificates: %w", err)
	}
	if len(clientCerts) == 0 {
		return nil, fmt.Errorf("no client certificate found in store")
	}

	// getCertificatesByType returns newest-first.
	certInfo := clientCerts[0]
	c, err := m.store.GetCertificate(certInfo.SerialNumber)
	if err != nil {
		return nil, fmt.Errorf("failed to retrieve client certificate data: %w", err)
	}
	if len(c.CertificatePEM) == 0 || len(c.PrivateKeyPEM) == 0 {
		return nil, fmt.Errorf("client certificate or private key is missing from store")
	}

	tlsCert, err := tls.X509KeyPair(c.CertificatePEM, c.PrivateKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to load client certificate key pair: %w", err)
	}
	return &tlsCert, nil
}

// GetStoragePath returns the certificate storage path
func (m *Manager) GetStoragePath() string {
	return m.store.GetStoragePath()
}

// Revoke adds serial to the revoked-serials list and persists it atomically.
//
// It does not require serial to be present in this node's local certificate
// store (m.store). That existence check used to gate revocation, but the
// certificate store stays node-local by design (Issue #3852 explicitly keeps
// FileStore out of scope), so on a clustered controller a serial issued on
// node A is legitimately absent from node B's local store — the local check
// could not tell "typo" apart from "issued elsewhere" and rejected the second
// case with a hard error, silently defeating any-node revocation (Issue
// #3761 escalation finding 2). Revoking a syntactically valid serial now
// always succeeds cluster-wide; only an empty serial or a genuine store
// failure returns an error.
func (m *Manager) Revoke(serial string) error {
	if serial == "" {
		return fmt.Errorf("cannot revoke an empty serial")
	}
	return m.revocation.Revoke(context.Background(), RevocationEntry{
		Serial:    serial,
		RevokedAt: time.Now().UTC(),
	})
}

// IsRevoked reports whether the given certificate serial number appears in the
// revoked-serials list. Called on every mTLS admin cert authentication
// request. Callers must treat a non-nil error as "cannot determine revocation
// status" and fail closed (deny), never fall through as if unrevoked — a read
// failure must never be interpreted as "not revoked."
func (m *Manager) IsRevoked(serial string) (bool, error) {
	return m.revocation.IsRevoked(context.Background(), serial)
}

// ListRevoked returns all revocation entries for auditing and --list output.
func (m *Manager) ListRevoked() ([]RevocationEntry, error) {
	return m.revocation.ListRevoked(context.Background())
}

// GetAllValidSigningCertificates returns the set of certificates that are valid
// for verifying config signatures right now. It uses GetAllValidCertificatesForPurpose
// as the source list, then filters by the signing cursor state:
//   - CurrentSerial is always included (if valid).
//   - RotatingSerial is included only while still within its overlap window and
//     not yet retired (cursor.RetiredAt).
//   - If no cursor file exists (no rotation in progress) all valid signing certs are returned.
func (m *Manager) GetAllValidSigningCertificates() ([]*CertificateInfo, error) {
	if m.signingKeys != nil {
		return m.allValidClusterSigningCertificates(context.Background())
	}
	all, err := m.GetAllValidCertificatesForPurpose(PurposeSigning)
	if err != nil {
		return nil, err
	}

	cursor, err := m.cursor.LoadCursor(context.Background())
	if err != nil {
		return nil, fmt.Errorf("failed to load signing cursor: %w", err)
	}

	if cursor == nil {
		return all, nil
	}

	allowed := make(map[string]bool, 2)
	allowed[cursor.CurrentSerial] = true

	if cursor.RotatingSerial != "" && cursor.RetiredAt == nil {
		overlapDuration := time.Duration(cursor.OverlapWindowDays) * 24 * time.Hour
		if time.Since(cursor.RotatedAt) < overlapDuration {
			allowed[cursor.RotatingSerial] = true
		}
	}

	result := make([]*CertificateInfo, 0, len(all))
	for _, info := range all {
		if allowed[info.SerialNumber] {
			result = append(result, info)
		}
	}
	return result, nil
}

// RevocationReasonSigningCert marks a revocation-store entry as a withdrawn
// config-signing certificate, as opposed to an operator (admin or client)
// certificate. ListRevokedSigningSerials filters on it.
const RevocationReasonSigningCert = "signing_certificate"

// maxSigningRevocationNoteLen bounds the operator-supplied note kept with a
// signing-certificate revocation.
const maxSigningRevocationNoteLen = 256

// Errors returned by RevokeSigningCertificate.
var (
	// ErrInvalidSerial is returned for a serial that does not have the shape the
	// certificate store accepts.
	ErrInvalidSerial = errors.New("invalid certificate serial number")
	// ErrRevokeCurrentSigningCert is returned when the named serial is the
	// current signing certificate. The operator rotates first, then revokes the
	// superseded serial.
	ErrRevokeCurrentSigningCert = errors.New("the current signing certificate cannot be revoked; rotate first")
	// ErrNotSigningCertificate is returned when the serial is well formed but does
	// not name a known config-signing certificate. It wraps ErrInvalidSerial so the
	// API maps it to 400: the signing revoke must never reach operator (admin,
	// client) or steward certificates, which have their own revoke path and
	// authorization.
	ErrNotSigningCertificate = fmt.Errorf("%w: not a known signing certificate", ErrInvalidSerial)
)

// RetireRotatingSigningCertificate marks the cursor's rotating serial retired
// once. It reports true only when this call performed the retirement; false
// means the cursor names a different rotating serial or it was already retired.
func (m *Manager) RetireRotatingSigningCertificate(rotatingSerial string) (bool, error) {
	cursor, err := m.cursor.MarkRetired(context.Background(), rotatingSerial, time.Now().UTC())
	if err != nil {
		return false, fmt.Errorf("mark signing certificate retired: %w", err)
	}
	return cursor != nil, nil
}

// RevokeSigningCertificate withdraws serial as a config-signing certificate: it
// is recorded in the revocation store with RevocationReasonSigningCert (visible
// to every node sharing the store) and, when it is the cursor's rotating serial,
// retired from the cursor. The current signing certificate is refused with
// ErrRevokeCurrentSigningCert. note is an operator-supplied explanation, bounded
// and appended to the stored reason.
func (m *Manager) RevokeSigningCertificate(serial, note string) error {
	if !serialNumberPattern.MatchString(serial) {
		return ErrInvalidSerial
	}
	if len(note) > maxSigningRevocationNoteLen {
		return fmt.Errorf("revocation reason exceeds %d characters", maxSigningRevocationNoteLen)
	}

	cursor, err := m.cursor.LoadCursor(context.Background())
	if err != nil {
		return fmt.Errorf("load signing cursor: %w", err)
	}
	currentSerial := ""
	if cursor != nil {
		currentSerial = cursor.CurrentSerial
	}
	if currentSerial == "" {
		if current, cErr := m.GetCurrentCertForPurpose(PurposeSigning); cErr == nil && current != nil {
			currentSerial = current.SerialNumber
		}
	}
	if serial == currentSerial {
		return ErrRevokeCurrentSigningCert
	}

	// The revocation store is shared with operator and steward certificates
	// (IsRevoked gates mTLS admin login), so only a serial that is known to be a
	// config-signing certificate may be written here. A serial the node-local
	// store records under any other type is refused outright; otherwise the
	// serial must be the cursor's rotating serial or held in the cluster signing
	// key store.
	if local, lerr := m.store.GetCertificate(serial); lerr == nil {
		if local.Type != CertificateTypeConfigSigning {
			return ErrNotSigningCertificate
		}
	} else {
		known := cursor != nil && cursor.RotatingSerial == serial
		if !known && m.signingKeys != nil {
			_, gerr := m.signingKeys.GetSigningKey(context.Background(), serial)
			switch {
			case gerr == nil:
				known = true
			case errors.Is(gerr, certinterfaces.ErrSigningKeyNotFound):
			default:
				return fmt.Errorf("resolve signing certificate: %w", gerr)
			}
		}
		if !known {
			return ErrNotSigningCertificate
		}
	}

	reason := RevocationReasonSigningCert
	if note != "" {
		reason += ": " + note
	}
	if err := m.revocation.Revoke(context.Background(), RevocationEntry{
		Serial:    serial,
		RevokedAt: time.Now().UTC(),
		Reason:    reason,
	}); err != nil {
		return fmt.Errorf("record signing certificate revocation: %w", err)
	}

	if cursor != nil && cursor.RotatingSerial == serial {
		if _, err := m.RetireRotatingSigningCertificate(serial); err != nil {
			return err
		}
	}
	return nil
}

// ListRevokedSigningSerials returns the serials revoked as signing certificates.
func (m *Manager) ListRevokedSigningSerials() ([]string, error) {
	entries, err := m.revocation.ListRevoked(context.Background())
	if err != nil {
		return nil, fmt.Errorf("list revoked signing certificates: %w", err)
	}
	var serials []string
	for _, e := range entries {
		if strings.HasPrefix(e.Reason, RevocationReasonSigningCert) {
			serials = append(serials, e.Serial)
		}
	}
	return serials, nil
}

// GetSigningCursorState returns the current signing cursor, or nil if no rotation
// has been initiated. Use this to inspect lifecycle state without modifying it.
func (m *Manager) GetSigningCursorState() (*SigningCertCursor, error) {
	return m.cursor.LoadCursor(context.Background())
}

// NewManagerFromSecretStore creates a Manager that loads or bootstraps the cluster CA
// from a SecretStore. The CA private key is never written to local disk.
//
// If no CA exists at caKeyPath in the store, a new CA is generated using config.CAConfig
// and published create-if-absent, so a key path that turns out to hold a CA already —
// a peer that won the race, or material the load could not read — is adopted rather
// than overwritten. A load failure that is not a genuine absence never reaches the
// generate branch at all. Only the CA public certificate is written to
// storagePath/ca/ca.crt so the TLS stack can load it; the private key remains
// in-process only.
//
// This is the cluster-mode entry point. Use NewManager for single-node deployments.
func NewManagerFromSecretStore(ctx context.Context, store secretsinterfaces.SecretStore, tenantID, caKeyPath string, config *ManagerConfig) (*Manager, error) {
	if store == nil {
		return nil, fmt.Errorf("secret store is required")
	}
	if tenantID == "" || caKeyPath == "" {
		return nil, fmt.Errorf("tenantID and caKeyPath are required")
	}
	if config == nil {
		return nil, fmt.Errorf("manager config is required")
	}
	if config.StoragePath == "" {
		return nil, fmt.Errorf("storage path is required")
	}

	if config.RenewalThresholdDays == 0 {
		config.RenewalThresholdDays = 30
	}

	fileStore, err := NewFileStore(config.StoragePath)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize certificate store: %w", err)
	}

	ca := &CA{}
	loadErr := ca.LoadCAFromSecretStore(ctx, store, tenantID, caKeyPath)
	if loadErr != nil {
		// Bootstrap only into an unclaimed key path. Material that is present but
		// unusable — a cert with no matching key, or a subordinate cert whose
		// issuer chain is missing — must surface as an error: generating a
		// replacement over it would silently re-root the fleet and invalidate
		// every certificate already issued under the published CA.
		if !errors.Is(loadErr, ErrCAMaterialAbsent) {
			return nil, fmt.Errorf("cluster CA material at %q could not be loaded and will not be replaced: %w",
				tenantID+"/"+caKeyPath, loadErr)
		}
		if config.CAConfig == nil {
			return nil, fmt.Errorf("CA config required to generate new cluster CA (load failed: %w)", loadErr)
		}

		// Generate CA in-memory: StoragePath="" prevents any disk write of ca.key.
		genConfig := &CAConfig{
			Organization:       config.CAConfig.Organization,
			Country:            config.CAConfig.Country,
			State:              config.CAConfig.State,
			City:               config.CAConfig.City,
			OrganizationalUnit: config.CAConfig.OrganizationalUnit,
			ValidityDays:       config.CAConfig.ValidityDays,
			KeySize:            config.CAConfig.KeySize,
			StoragePath:        "",
		}

		newCA, err := NewCA(genConfig)
		if err != nil {
			return nil, fmt.Errorf("failed to create cluster CA: %w", err)
		}
		if err := newCA.Initialize(genConfig); err != nil {
			return nil, fmt.Errorf("failed to initialize cluster CA: %w", err)
		}
		// The publish is create-if-absent, so it also fails when the key path was
		// in fact claimed — by a peer that won the race, or by material the load
		// above could not see because the read itself failed. In that case the
		// published material is the cluster's real CA and this node adopts it
		// rather than replacing it; the generated CA is discarded unpublished.
		if err := newCA.StoreCAToSecretStore(ctx, store, tenantID, caKeyPath); err != nil {
			published := &CA{}
			if adoptErr := published.LoadCAFromSecretStore(ctx, store, tenantID, caKeyPath); adoptErr != nil {
				return nil, fmt.Errorf("failed to store cluster CA in secret store: %w", err)
			}
			ca = published
		} else {
			ca = newCA
		}
	}

	// Write only the CA certificate (public) to disk for TLS config.
	// The private key is intentionally NOT written to disk on cluster nodes.
	caDir := filepath.Join(config.StoragePath, "ca")
	if err := os.MkdirAll(caDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create CA directory: %w", err)
	}
	caCertPEM, err := ca.GetCACertificate()
	if err != nil {
		return nil, fmt.Errorf("failed to get CA certificate: %w", err)
	}
	if err := os.WriteFile(filepath.Join(caDir, "ca.crt"), caCertPEM, 0600); err != nil {
		return nil, fmt.Errorf("failed to write CA certificate to disk: %w", err)
	}

	validator := NewValidator(ca.certificate)
	renewer := newManagerRenewer(config, ca, fileStore, validator)

	revStore, err := resolveRevocationStore(config)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize revocation store: %w", err)
	}
	cursorStore, err := resolveSigningCursorStore(config)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize signing cursor store: %w", err)
	}

	return &Manager{
		ca:          ca,
		store:       fileStore,
		validator:   validator,
		renewer:     renewer,
		config:      config,
		revocation:  revStore,
		cursor:      cursorStore,
		signingKeys: config.SigningKeyStore,
	}, nil
}

// NewManagerFromCAMaterial builds a Manager whose active CA identity is an
// already-issued certificate and its caller-held private key, with issuerChainPEM
// recorded as the chain from that certificate's own issuer up to and including
// the ultimate trust root (empty when certPEM is itself a root).
//
// issuerChainPEM is validated in full before it is recorded (see
// validateIssuerChain): it must be ordered nearest-issuer-first with the root
// last, every entry must be signed by its successor, its first entry must have
// issued certPEM, and its terminal entry must be self-signed. A chain supplied in
// the conventional root-first bundle order is rejected here rather than silently
// publishing an intermediate as the fleet's permanent trust anchor.
//
// This is the in-memory primitive underneath what will become S3's
// ImportSubordinateCA (vault-backed offline-root import) — that story adds the
// storage plumbing; this story only needs the resulting shape to exist so
// callers outside pkg/cert can exercise "the cert manager is backed by an
// intermediate CA" (Issue #3778) without waiting on it. Production managers are
// built via NewManager or NewManagerFromSecretStore.
func NewManagerFromCAMaterial(config *ManagerConfig, certPEM, keyPEM, issuerChainPEM []byte) (*Manager, error) {
	if config == nil {
		return nil, fmt.Errorf("manager config is required")
	}
	if config.StoragePath == "" {
		return nil, fmt.Errorf("storage path is required")
	}
	if config.RenewalThresholdDays == 0 {
		config.RenewalThresholdDays = 30
	}

	store, err := NewFileStore(config.StoragePath)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize certificate store: %w", err)
	}

	x509Cert, err := ParseCertificateFromPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CA certificate: %w", err)
	}

	parsedKey, err := ParsePrivateKeyFromPEM(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse CA private key: %w", err)
	}
	rsaKey, ok := parsedKey.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("CA private key must be RSA, got unsupported key type")
	}

	if err := ValidateKeyPair(certPEM, keyPEM); err != nil {
		return nil, fmt.Errorf("CA key does not match certificate: %w", err)
	}

	// The issuer chain is caller-supplied material whose terminal entry becomes the
	// fleet's permanently-pinned trust anchor (GetCACertificate -> ca/ca.crt,
	// installers, registration/refresh ca_cert, steward TOFU pin). Validate it here,
	// at the boundary it enters on, rather than trusting its position: reject unless
	// it links to certPEM, links internally, and terminates in a self-signed root.
	if err := validateIssuerChain(x509Cert, issuerChainPEM); err != nil {
		return nil, fmt.Errorf("invalid CA issuer chain: %w", err)
	}

	org := "CFGMS"
	if len(x509Cert.Subject.Organization) > 0 {
		org = x509Cert.Subject.Organization[0]
	}

	ca := &CA{
		certificate:    x509Cert,
		privateKey:     rsaKey,
		config:         &CAConfig{Organization: org},
		initialized:    true,
		issuerChainPEM: issuerChainPEM,
	}

	validator := NewValidator(ca.certificate)
	renewer := newManagerRenewer(config, ca, store, validator)

	revStore, err := resolveRevocationStore(config)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize revocation store: %w", err)
	}
	cursorStore, err := resolveSigningCursorStore(config)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize signing cursor store: %w", err)
	}

	return &Manager{
		ca:          ca,
		store:       store,
		validator:   validator,
		renewer:     renewer,
		config:      config,
		revocation:  revStore,
		cursor:      cursorStore,
		signingKeys: config.SigningKeyStore,
	}, nil
}
