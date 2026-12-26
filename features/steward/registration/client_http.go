// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package registration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	cryptorand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"time"

	stewardconfig "github.com/cfgis/cfgms/features/steward/config"
	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/logging"
)

// RegistrationRequest represents a registration request to the controller.
type RegistrationRequest struct {
	Token          string `json:"token"`
	DeviceID       string `json:"device_id,omitempty"`        // 64-char hex SHA-256 of Ed25519 public key (Issue #2094)
	IdentityKeyPub string `json:"identity_key_pub,omitempty"` // base64 public key: raw Ed25519 or PKIX DER for ecdsa-p256 (Issue #2094)

	// KeyAlgorithm is "ed25519" or "ecdsa-p256"; KeyProtectionLevel is "file",
	// "tpm" or "secure-enclave" (ADR-034 §7).
	KeyAlgorithm       string `json:"key_algorithm,omitempty"`
	KeyProtectionLevel string `json:"key_protection_level,omitempty"`

	// CloneOf is the steward ID of the device this one was copied from. Set only
	// by a steward that was refused as a copy and re-keyed (ADR-034 §4). The
	// controller records it for the operator and never uses it for an approval,
	// tenant or authorization decision.
	CloneOf string `json:"clone_of,omitempty"`

	// CloneReason says why the steward reports a prior identity. Set only to
	// "broken_trust" by a steward that could not trust its own stored identity
	// or CA and re-keyed (ADR-034); the controller then admits it locked. Never
	// set for an ordinary copy.
	CloneReason string `json:"clone_reason,omitempty"`

	// CSRPEM is a PEM-encoded CERTIFICATE REQUEST over a keypair the steward
	// generates locally at registration time (Issue #3780). The controller signs
	// this public key into the steward's mTLS client certificate; the matching
	// private key never crosses the wire. Set by Register, not by callers.
	CSRPEM string `json:"csr_pem,omitempty"`

	// Best-effort identity hints seeded into initial DNA so the controller is not
	// blind to connected stewards before their first DNA sync (Issue #2640).
	Hostname string `json:"hostname,omitempty"`
	OS       string `json:"os,omitempty"`
}

// RegistrationResponse represents the response from the controller for an approved registration.
type RegistrationResponse struct {
	Success       bool   `json:"success"`
	StewardID     string `json:"steward_id,omitempty"`
	TenantID      string `json:"tenant_id,omitempty"`
	ControllerURL string `json:"controller_url,omitempty"`
	Group         string `json:"group,omitempty"`
	Error         string `json:"error,omitempty"`

	// Unified transport address for gRPC-over-QUIC connection (Issue #513)
	TransportAddress string `json:"transport_address,omitempty"`

	// Certificate fields
	ClientCert string `json:"client_cert,omitempty"`
	CACert     string `json:"ca_cert,omitempty"`

	// ClientKeyPEM is never part of the wire response (Issue #3780: the controller
	// never generates or sees a private key for this credential). Register
	// populates it locally, after the response is decoded, by combining the
	// locally generated CSR keypair with the returned certificate.
	ClientKeyPEM string `json:"-"`

	// IssuerChain is the PEM-concatenated chain from ClientCert's direct issuer up
	// to (but not including) CACert (Issue #3778). Empty for a self-hosted,
	// root-only controller; populated when the controller's cert manager is backed
	// by an imported regional intermediate.
	IssuerChain string `json:"issuer_chain,omitempty"`

	// Controller's server certificate for configuration signature verification (Story #315)
	// Used by steward to verify configurations signed by this controller
	// In HA clusters, stewards collect and trust certs from all controllers
	ServerCert string `json:"server_cert,omitempty"`

	// Story #377: Dedicated config signing certificate (separated architecture)
	// When present, steward should prefer this for config signature verification
	SigningCert string `json:"signing_cert,omitempty"`
}

// RegistrationStatusResponse is the response from GET /api/v1/registration/status/{pending_id}.
// When status is "claimed", all cert fields are populated; other statuses include only Status.
type RegistrationStatusResponse struct {
	Status string `json:"status"`

	StewardID        string `json:"steward_id,omitempty"`
	TenantID         string `json:"tenant_id,omitempty"`
	Group            string `json:"group,omitempty"`
	ControllerURL    string `json:"controller_url,omitempty"`
	TransportAddress string `json:"transport_address,omitempty"`
	ClientCert       string `json:"client_cert,omitempty"`
	CACert           string `json:"ca_cert,omitempty"`

	// ClientKeyPEM is never part of the wire response (Issue #3780). PollStatus
	// populates it locally, after the response is decoded, from the keypair the
	// original Register call generated for this pending registration's CSR.
	ClientKeyPEM string `json:"-"`

	IssuerChain string `json:"issuer_chain,omitempty"`
	ServerCert  string `json:"server_cert,omitempty"`
	SigningCert string `json:"signing_cert,omitempty"`
}

// RegistrationPendingResponse is returned by the controller with HTTP 202 when a registration
// is quarantined pending operator approval. It contains no certificate fields (Issue #1693).
// Callers must check whether Register returned a pending response and enter a poll loop (story 7).
type RegistrationPendingResponse struct {
	PendingID string `json:"pending_id"`
	StewardID string `json:"steward_id"`
	TenantID  string `json:"tenant_id"`
	Group     string `json:"group"`
	Status    string `json:"status"`
}

// enrollmentStatusClaimed is the registration status the controller reports once a
// pending registration has been approved and its certificate set issued.
const enrollmentStatusClaimed = "claimed"

// HTTPClient handles steward registration via REST API
type HTTPClient struct {
	controllerURL string
	httpClient    *http.Client
	logger        logging.Logger

	// fenceRatchet is the steward's persisted Raft-term fence state (Issue #3437).
	// It is non-nil only when HTTPConfig.CertStoreDir is set. A completed enrollment
	// that returns a verified fresh certificate set clears it; see
	// resetFenceRatchetOnEnrollment.
	fenceRatchet *stewardconfig.FenceRatchet

	// checkRoot is HTTPConfig.CheckRoot.
	checkRoot func(caPEM string) error

	// pendingClientKey is the private key generated by the most recent Register
	// call, held only in memory (Issue #3780). Register submits its public half as
	// a CSR; when the matching certificate arrives later via a claimed PollStatus
	// response, this key is what pairs with it. Never serialized, never sent.
	pendingClientKey *ecdsa.PrivateKey
}

// HTTPConfig holds configuration for HTTP registration
type HTTPConfig struct {
	ControllerURL string
	Timeout       time.Duration
	// CACertPath is the optional path to a PEM-encoded CA certificate used to verify
	// the controller's TLS certificate during registration. When empty, system root CAs are used
	// (unless CAPEM is set).
	CACertPath string
	// CAPEM is an inline PEM-encoded CA certificate. Takes precedence over CACertPath when set.
	// Used in install-pinned and TOFU modes to provide the pinned CA without requiring a disk read.
	CAPEM string
	// CertStoreDir is the steward's on-disk state root (the same directory the transport
	// client uses for the fence ratchet, features/steward/client/client_transport.go).
	// When set, a completed enrollment whose certificate set verifies clears the persisted
	// Raft-term fence ratchet stored there (Issue #3437). When empty, the client performs
	// no ratchet reset at all — callers that do not own the steward's durable state, such
	// as the certificate-refresh path, leave it unset deliberately.
	CertStoreDir string
	// CheckRoot is set for a steward that is already pinned to a controller root. It
	// receives the CA certificate of a completed enrollment and returns an error when
	// that is not a pinned root. The client then also requires the issued client
	// certificate to chain to that CA. A response that fails either is returned as an
	// ErrControllerRootRefused error and leaves the term fence as it is. When nil, the
	// steward enrolls for the first time and has no root to compare with.
	CheckRoot func(caPEM string) error
	Logger    logging.Logger
}

// serverCAPEM returns the CA the controller's TLS certificate is verified against,
// or nil for the system roots. The inline CAPEM takes precedence over CACertPath.
func (cfg *HTTPConfig) serverCAPEM() ([]byte, error) {
	if cfg.CAPEM != "" {
		return []byte(cfg.CAPEM), nil
	}
	if cfg.CACertPath == "" {
		return nil, nil
	}
	caPEM, err := os.ReadFile(cfg.CACertPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read CA cert from %q: %w", cfg.CACertPath, err)
	}
	return caPEM, nil
}

// NewHTTPClient creates a new HTTP-based registration client
func NewHTTPClient(cfg *HTTPConfig) (*HTTPClient, error) {
	if cfg.ControllerURL == "" {
		return nil, fmt.Errorf("controller URL is required")
	}
	if cfg.Logger == nil {
		return nil, fmt.Errorf("logger is required")
	}

	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}

	caPEM, err := cfg.serverCAPEM()
	if err != nil {
		return nil, err
	}

	transport := &http.Transport{}
	if len(caPEM) > 0 {
		parsed, err := url.Parse(cfg.ControllerURL)
		if err != nil {
			return nil, fmt.Errorf("failed to parse controller URL: %w", err)
		}

		tlsCfg, err := cert.CreateClientTLSConfig(nil, nil, caPEM, parsed.Hostname(), tls.VersionTLS12)
		if err != nil {
			return nil, fmt.Errorf("failed to create TLS config from CA cert: %w", err)
		}
		transport.TLSClientConfig = tlsCfg
	}

	client := &HTTPClient{
		controllerURL: cfg.ControllerURL,
		httpClient: &http.Client{
			Timeout:   timeout,
			Transport: transport,
		},
		logger:    cfg.Logger,
		checkRoot: cfg.CheckRoot,
	}
	if cfg.CertStoreDir != "" {
		client.fenceRatchet = stewardconfig.NewFenceRatchet(cfg.CertStoreDir)
	}

	return client, nil
}

// Register registers the steward with the controller using a registration token.
//
// Returns (*RegistrationResponse, nil, nil) on HTTP 200 (approved).
// Returns (nil, *RegistrationPendingResponse, nil) on HTTP 202 (quarantined, pending approval).
// Returns (nil, nil, error) on any other status or transport failure.
// Callers must distinguish the pending case and enter a poll loop (story 7).
func (c *HTTPClient) Register(ctx context.Context, req RegistrationRequest) (*RegistrationResponse, *RegistrationPendingResponse, error) {
	registrationURL := fmt.Sprintf("%s/api/v1/register", c.controllerURL)

	// Generate the steward's mTLS keypair locally and submit only the public half
	// as a CSR (Issue #3780). priv is held on the client (not sent) so a later
	// claimed PollStatus response for this same pending registration can be
	// paired with it.
	priv, err := GenerateStewardKeypair()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate steward keypair: %w", err)
	}
	csrPEM, err := BuildRegistrationCSR(priv, req.DeviceID)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to build registration certificate signing request: %w", err)
	}
	req.CSRPEM = csrPEM
	c.pendingClientKey = priv

	jsonBody, err := json.Marshal(req)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal registration request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, registrationURL, bytes.NewBuffer(jsonBody))
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create HTTP request: %w", err)
	}

	httpReq.Header.Set("Content-Type", "application/json")

	c.logger.Info("Sending registration request to controller", "url", registrationURL)

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to send registration request: %w", err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			c.logger.Warn("Failed to close response body", "error", closeErr)
		}
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read response body: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		regResp, err := c.approvedResponse(body, priv)
		return regResp, nil, err

	case http.StatusAccepted:
		var pending RegistrationPendingResponse
		if err := json.Unmarshal(body, &pending); err != nil {
			return nil, nil, fmt.Errorf("failed to parse pending registration response: %w", err)
		}
		c.logger.Info("Registration pending operator approval",
			"pending_id", logging.SanitizeLogValue(pending.PendingID),
			"steward_id", logging.SanitizeLogValue(pending.StewardID),
			"tenant_id", logging.SanitizeLogValue(pending.TenantID))
		return nil, &pending, nil

	case http.StatusConflict:
		return nil, nil, ErrDeviceAlreadyRegistered

	default:
		return nil, nil, fmt.Errorf("registration failed with status %d: %s", resp.StatusCode, string(body))
	}
}

// approvedResponse decodes the approved registration in body and pairs its
// certificate with priv, the key of the submitted CSR. No client_key field exists on
// the wire response to read (Issue #3780).
func (c *HTTPClient) approvedResponse(body []byte, priv *ecdsa.PrivateKey) (*RegistrationResponse, error) {
	var regResp RegistrationResponse
	if err := json.Unmarshal(body, &regResp); err != nil {
		return nil, fmt.Errorf("failed to parse registration response: %w", err)
	}
	keyPEM, err := EncodeECDSAPrivateKeyPEM(priv)
	if err != nil {
		return nil, fmt.Errorf("failed to encode steward private key: %w", err)
	}
	regResp.ClientKeyPEM = keyPEM
	// Enrollment completed with a fresh certificate set: clear the persisted
	// Raft-term fence so a rebuilt controller cluster (terms restart at 1) is not
	// permanently rejected (Issue #3437).
	if err := c.completeEnrollment(regResp.enrollmentCertSet()); err != nil {
		return nil, err
	}
	c.logger.Info("Registration successful",
		"steward_id", logging.SanitizeLogValue(regResp.StewardID),
		"tenant_id", logging.SanitizeLogValue(regResp.TenantID),
		"group", logging.SanitizeLogValue(regResp.Group))
	return &regResp, nil
}

// PollStatus polls GET /api/v1/registration/status/{pendingID} once, authenticating with regToken.
// Before the HTTP call it sleeps for computePollInterval(baseInterval, jitter); pass both as 0 to
// skip the sleep (useful in tests). On HTTP 410 Gone the entry was already claimed; returns
// &RegistrationStatusResponse{Status:"claimed"} so callers can stop polling.
func (c *HTTPClient) PollStatus(ctx context.Context, pendingID, regToken string, baseInterval, jitter time.Duration) (*RegistrationStatusResponse, error) {
	if interval := computePollInterval(baseInterval, jitter); interval > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(interval):
		}
	}

	pollURL := fmt.Sprintf("%s/api/v1/registration/status/%s", c.controllerURL, pendingID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pollURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create status request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+regToken)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to poll registration status: %w", err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			c.logger.Warn("Failed to close status response body", "error", closeErr)
		}
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read status response body: %w", err)
	}

	if resp.StatusCode == http.StatusGone {
		// Already claimed elsewhere: no certificate set is issued to this caller, so
		// this is not an enrollment completion and never resets the fence ratchet.
		return &RegistrationStatusResponse{Status: enrollmentStatusClaimed}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status poll failed with HTTP %d: %s", resp.StatusCode, string(body))
	}

	var statusResp RegistrationStatusResponse
	if err := json.Unmarshal(body, &statusResp); err != nil {
		return nil, fmt.Errorf("failed to parse status response: %w", err)
	}
	if statusResp.Status == enrollmentStatusClaimed {
		if err := c.completeClaim(&statusResp, pendingID); err != nil {
			return nil, err
		}
	}
	return &statusResp, nil
}

// completeClaim finishes a claimed poll response: it adds the client key and
// completes the enrollment.
func (c *HTTPClient) completeClaim(claimed *RegistrationStatusResponse, pendingID string) error {
	// Pair the controller-signed certificate with the private key generated by
	// this client's original Register call for this pending registration's CSR
	// (Issue #3780). c.pendingClientKey is nil when this client instance never
	// called Register and was given no key through ResumePendingClientKey.
	if c.pendingClientKey != nil {
		keyPEM, keyErr := EncodeECDSAPrivateKeyPEM(c.pendingClientKey)
		if keyErr != nil {
			return fmt.Errorf("failed to encode steward private key: %w", keyErr)
		}
		claimed.ClientKeyPEM = keyPEM
	} else if claimed.ClientCert != "" {
		// The caller must not treat this as a usable enrollment (Issue #3780).
		c.logger.Warn("Claimed registration has no matching in-memory steward private key; the issued certificate cannot be paired with a usable identity on this process instance",
			"pending_id", logging.SanitizeLogValue(pendingID),
			"steward_id", logging.SanitizeLogValue(claimed.StewardID))
	}
	// Approved registration carrying the issued certificate set: same enrollment
	// completion as Register's HTTP 200 branch, reached via operator approval. A
	// claimed answer without a certificate is a record collected earlier.
	if claimed.ClientCert != "" {
		if err := c.completeEnrollment(claimed.enrollmentCertSet()); err != nil {
			return err
		}
	}
	return nil
}

// PendingClientKeyPEM returns the PKCS8 PEM encoding of the private key this
// client generated for its most recent Register call. A caller that persists
// pending-registration state across restarts (e.g. cmd/steward's PendingState)
// uses this to save the key alongside the pending ID, so a later process
// instance can resume polling without losing the ability to pair an eventually
// claimed certificate with the key that was actually submitted in the CSR
// (Issue #3780 follow-up: without this, a restart during the quarantine poll
// window orphans the steward — see ResumePendingClientKey).
// Returns an error if Register has not been called on this client instance.
func (c *HTTPClient) PendingClientKeyPEM() (string, error) {
	if c.pendingClientKey == nil {
		return "", fmt.Errorf("no pending client key: Register has not been called on this client instance")
	}
	return EncodeECDSAPrivateKeyPEM(c.pendingClientKey)
}

// ResumePendingClientKey restores a private key generated by an earlier process
// instance's Register call (via PendingClientKeyPEM), so this client's
// PollStatus can pair a later claimed certificate with it exactly as if this
// instance had generated the key itself (Issue #3780 follow-up).
func (c *HTTPClient) ResumePendingClientKey(keyPEM string) error {
	priv, err := decodeECDSAPrivateKeyPEM(keyPEM)
	if err != nil {
		return fmt.Errorf("failed to decode persisted steward private key: %w", err)
	}
	c.pendingClientKey = priv
	return nil
}

// GenerateStewardKeypair generates a fresh ECDSA P-256 keypair for a steward
// registration or registration-refresh CSR. Mirrors cmd/cfg/cmd/credential_enroll.go's
// generateECDSAP256Keypair — the steward package cannot import cmd/cfg/cmd, so
// this is a parallel implementation of the same pattern. Exported so cmd/steward
// can generate the fresh keypair a refresh renews the credential with (Issue #3781)
// without duplicating the implementation. The private key this returns never
// leaves the process that called it.
func GenerateStewardKeypair() (*ecdsa.PrivateKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), cryptorand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate keypair: %w", err)
	}
	return priv, nil
}

// BuildRegistrationCSR generates a self-signed PEM CERTIFICATE REQUEST over priv's
// public key. Mirrors cmd/cfg/cmd/credential_enroll.go's buildEnrolCSR exactly —
// the controller's registration handler verifies this request's own signature
// (features/controller/api/handlers_credential_requests.go parseAndVerifyCSR)
// before ever seeing priv's public key. priv never appears in the result. Exported
// so cmd/steward can build the CSR for a registration-refresh renewal (Issue #3781).
func BuildRegistrationCSR(priv *ecdsa.PrivateKey, commonName string) (string, error) {
	if commonName == "" {
		commonName = "cfgms-steward"
	}
	template := &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: commonName},
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}
	der, err := x509.CreateCertificateRequest(cryptorand.Reader, template, priv)
	if err != nil {
		return "", fmt.Errorf("failed to create registration certificate signing request: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), nil
}

// EncodeECDSAPrivateKeyPEM PKCS8-encodes priv for local combination with the
// controller-issued certificate. priv is never marshaled anywhere but into this
// in-memory PEM value, which the caller pairs with a certificate and never
// transmits. Exported so cmd/steward can encode the fresh key it generates for a
// registration-refresh renewal (Issue #3781).
func EncodeECDSAPrivateKeyPEM(priv *ecdsa.PrivateKey) (string, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", fmt.Errorf("failed to marshal steward private key: %w", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// decodeECDSAPrivateKeyPEM is the inverse of EncodeECDSAPrivateKeyPEM, used by
// ResumePendingClientKey to restore a persisted pending-registration key.
func decodeECDSAPrivateKeyPEM(keyPEM string) (*ecdsa.PrivateKey, error) {
	block, _ := pem.Decode([]byte(keyPEM))
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in steward private key")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse PKCS8 steward private key: %w", err)
	}
	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("steward private key is not an ECDSA key")
	}
	return ecKey, nil
}

// computePollInterval returns base + a random duration in [0, jitter).
// Returns base unchanged when jitter is 0 (test/immediate-poll mode).
func computePollInterval(base, jitter time.Duration) time.Duration {
	if jitter <= 0 {
		return base
	}
	// #nosec G115,G404 -- jitter is a positive int64 duration, so the uint64
	// conversion is lossless; math/rand is intentionally used for non-security
	// poll scheduling and never influences authentication or authorization.
	return base + time.Duration(rand.N(uint64(jitter)))
}

// RefreshChallenge requests a nonce from the controller for the registration-refresh handshake.
// Returns ErrRefreshRejected when the controller returns HTTP 403 (revoked or dormant device).
// Returns the challenge response on HTTP 200.
func (c *HTTPClient) RefreshChallenge(ctx context.Context, deviceID string) (*RefreshChallengeResponse, error) {
	challengeURL := fmt.Sprintf("%s/api/v1/stewards/%s/refresh/challenge", c.controllerURL, deviceID)

	reqBody, err := json.Marshal(struct {
		DeviceID string `json:"device_id"`
	}{DeviceID: deviceID})
	if err != nil {
		return nil, fmt.Errorf("marshal refresh challenge request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, challengeURL, bytes.NewBuffer(reqBody))
	if err != nil {
		return nil, fmt.Errorf("create refresh challenge request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send refresh challenge request: %w", err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			c.logger.Warn("Failed to close refresh challenge response body", "error", closeErr)
		}
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read refresh challenge response: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		var cr RefreshChallengeResponse
		if err := json.Unmarshal(body, &cr); err != nil {
			return nil, fmt.Errorf("parse refresh challenge response: %w", err)
		}
		return &cr, nil
	case http.StatusForbidden:
		return nil, ErrRefreshRejected
	case http.StatusNotFound:
		return nil, ErrRefreshUnknownDevice
	default:
		return nil, fmt.Errorf("refresh challenge failed with HTTP %d: %s", resp.StatusCode, string(body))
	}
}

// RefreshComplete submits the proof-of-possession signature and a CSR over a fresh
// keypair to complete the registration-refresh handshake (Issue #3781).
// pop is the Ed25519 signature over sha256(nonce_bytes || device_id_utf8 || server_ts_big_endian_uint64).
// issuedAt must be the server_ts value from the challenge response (Unix nanoseconds), used by the
// controller's IssuedAt gate to verify the request arrived within the 60s nonce window.
// csrPEM is a PEM-encoded CERTIFICATE REQUEST over a keypair the caller generates locally
// for the renewed credential (see GenerateStewardKeypair / BuildRegistrationCSR) — the
// controller signs this public key; the matching private key never crosses the wire.
//
// provenance carries the host attributes collected on this machine (ADR-034 §2); the
// controller compares them against the recorded baseline for the auto_accept demotion.
// Nil omits the field.
//
// Returns (*RefreshCompleteResponse, nil) on HTTP 200 (cert issued immediately).
// Returns (nil, ErrRefreshPending) on HTTP 202 (request queued for manual approval).
// Returns (nil, ErrRefreshRejected) on HTTP 403 (device revoked or dormant).
func (c *HTTPClient) RefreshComplete(ctx context.Context, deviceID, tenantID, nonce string, issuedAt int64, pop []byte, csrPEM string, provenance map[string]string) (*RefreshCompleteResponse, error) {
	completeURL := fmt.Sprintf("%s/api/v1/stewards/%s/refresh/complete", c.controllerURL, deviceID)

	reqBody, err := json.Marshal(struct {
		TenantID  string `json:"tenant_id,omitempty"`
		Nonce     string `json:"nonce"`
		IssuedAt  int64  `json:"issued_at"` // server_ts from challenge (Unix nanoseconds)
		Signature string `json:"signature"` // base64url Ed25519 sig over PoP digest
		CSRPEM    string `json:"csr_pem"`

		Provenance map[string]string `json:"provenance,omitempty"`
	}{
		TenantID:   tenantID,
		Nonce:      nonce,
		IssuedAt:   issuedAt,
		Signature:  base64.RawURLEncoding.EncodeToString(pop),
		CSRPEM:     csrPEM,
		Provenance: provenance,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal refresh complete request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, completeURL, bytes.NewBuffer(reqBody))
	if err != nil {
		return nil, fmt.Errorf("create refresh complete request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send refresh complete request: %w", err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			c.logger.Warn("Failed to close refresh complete response body", "error", closeErr)
		}
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read refresh complete response: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		var cr RefreshCompleteResponse
		if err := json.Unmarshal(body, &cr); err != nil {
			return nil, fmt.Errorf("parse refresh complete response: %w", err)
		}
		return &cr, nil
	case http.StatusAccepted:
		return nil, refreshPendingFromBody(body)
	case http.StatusForbidden:
		return nil, ErrRefreshRejected
	case http.StatusNotFound:
		return nil, ErrRefreshUnknownDevice
	default:
		return nil, fmt.Errorf("refresh complete failed with HTTP %d: %s", resp.StatusCode, string(body))
	}
}

// RepairCompleteRequest is the body of a repair completion: the refresh-complete
// endpoint with the repair fields. The steward rotates its identity key, proving
// possession with both the old and the new key over (steward ID, repair ID, new
// public key, CSR); the nonce fields of an ordinary refresh are not used.
type RepairCompleteRequest struct {
	TenantID            string `json:"tenant_id,omitempty"`
	CSRPEM              string `json:"csr_pem"`
	RepairID            string `json:"repair_id"`
	NewIdentityKeyPub   string `json:"new_identity_key_pub"`   // base64url
	NewIdentityKeyAlg   string `json:"new_identity_key_alg"`   // "ed25519" or "ecdsa-p256"
	NewIdentityKeyLevel string `json:"new_identity_key_level"` // "file", "tpm" or "secure-enclave"
	OldKeyProof         string `json:"old_key_proof"`          // base64url
	NewKeyProof         string `json:"new_key_proof"`          // base64url
}

// RepairRefusedError is the controller's refusal of a repair completion: an HTTP
// 4xx answer. The refusal is final for that request (a used or expired repair, a
// wrong state, a failed proof); a caller must not retry it. Transport failures
// and 5xx answers are returned as ordinary errors, which a caller may retry with
// the same request.
type RepairRefusedError struct {
	Status int
	Body   string
}

func (e *RepairRefusedError) Error() string {
	return fmt.Sprintf("repair completion refused with HTTP %d: %s", e.Status, e.Body)
}

// RepairComplete submits a repair completion for the steward whose current device
// ID is deviceID. It returns the certificate response on HTTP 200 and a
// *RepairRefusedError on any other 4xx answer.
func (c *HTTPClient) RepairComplete(ctx context.Context, deviceID string, rc RepairCompleteRequest) (*RefreshCompleteResponse, error) {
	completeURL := fmt.Sprintf("%s/api/v1/stewards/%s/refresh/complete", c.controllerURL, deviceID)
	reqBody, err := json.Marshal(rc)
	if err != nil {
		return nil, fmt.Errorf("marshal repair completion request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, completeURL, bytes.NewBuffer(reqBody))
	if err != nil {
		return nil, fmt.Errorf("create repair completion request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send repair completion request: %w", err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			c.logger.Warn("Failed to close repair completion response body", "error", logging.SanitizeLogValue(closeErr.Error()))
		}
	}()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("read repair completion response: %w", err)
	}
	return repairCompleteResult(resp.StatusCode, body)
}

// repairCompleteResult maps the controller's answer to a repair completion: a
// certificate response, a final refusal (4xx) or a retryable failure.
func repairCompleteResult(status int, body []byte) (*RefreshCompleteResponse, error) {
	if status == http.StatusOK {
		var cr RefreshCompleteResponse
		if err := json.Unmarshal(body, &cr); err != nil {
			return nil, fmt.Errorf("parse repair completion response: %w", err)
		}
		return &cr, nil
	}
	retryable := status < 400 || status >= 500 || status == http.StatusRequestTimeout || status == http.StatusTooManyRequests
	if retryable {
		return nil, fmt.Errorf("repair completion failed with HTTP %d", status)
	}
	return nil, &RepairRefusedError{Status: status, Body: string(body)}
}

// refreshPendingFromBody builds the RefreshPendingError for a 202 response.
func refreshPendingFromBody(body []byte) error {
	var queued struct {
		PendingID string `json:"pending_id"`
	}
	_ = json.Unmarshal(body, &queued)
	return &RefreshPendingError{PendingID: queued.PendingID}
}

// RefreshClaim collects the outcome of a queued refresh (Issue #4532), proving
// possession with a fresh challenge exactly as RefreshComplete does.
//
// Returns (*RefreshCompleteResponse, nil) on HTTP 200 (approved; the certificate
// signs the CSR submitted with the original RefreshComplete, so the caller pairs
// it with the private key it kept for that request). Returns a
// *RefreshPendingError on 202, ErrRefreshRejected on 403, and
// ErrRefreshNotAvailable on 404 (expired, already collected, or unknown).
// provenance carries the host attributes collected on this machine; when the
// claim delivers an operator-approved refresh the controller records them as the
// new baseline (ADR-034 §2).
func (c *HTTPClient) RefreshClaim(ctx context.Context, deviceID, pendingID, nonce string, issuedAt int64, pop []byte, provenance map[string]string) (*RefreshCompleteResponse, error) {
	claimURL := fmt.Sprintf("%s/api/v1/stewards/%s/refresh/claim", c.controllerURL, deviceID)

	reqBody, err := json.Marshal(struct {
		PendingID string `json:"pending_id"`
		Nonce     string `json:"nonce"`
		IssuedAt  int64  `json:"issued_at"`
		Signature string `json:"signature"`

		Provenance map[string]string `json:"provenance,omitempty"`
	}{
		PendingID:  pendingID,
		Nonce:      nonce,
		IssuedAt:   issuedAt,
		Signature:  base64.RawURLEncoding.EncodeToString(pop),
		Provenance: provenance,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal refresh claim request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, claimURL, bytes.NewBuffer(reqBody))
	if err != nil {
		return nil, fmt.Errorf("create refresh claim request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("send refresh claim request: %w", err)
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			c.logger.Warn("Failed to close refresh claim response body", "error", closeErr)
		}
	}()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read refresh claim response: %w", err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		var cr RefreshCompleteResponse
		if err := json.Unmarshal(body, &cr); err != nil {
			return nil, fmt.Errorf("parse refresh claim response: %w", err)
		}
		return &cr, nil
	case http.StatusAccepted:
		return nil, &RefreshPendingError{PendingID: pendingID}
	case http.StatusForbidden:
		return nil, ErrRefreshRejected
	case http.StatusNotFound:
		return nil, ErrRefreshNotAvailable
	default:
		return nil, fmt.Errorf("refresh claim failed with HTTP %d: %s", resp.StatusCode, string(body))
	}
}

// enrollmentCertSet is the certificate material a completed enrollment exchange
// returns. It is the evidence the fence-ratchet reset verifies before it touches
// the steward's persisted fence state.
type enrollmentCertSet struct {
	stewardID   string
	clientCert  string
	clientKey   string
	caCert      string
	issuerChain string
}

// complete reports whether the response carried a full certificate set. Responses
// that carry none (a 202 pending registration, a 410 already-claimed poll) are not
// enrollment completions and never trigger the reset. issuerChain is additive
// (Issue #3778) and never required: a self-hosted, root-only controller carries
// none, and that is not a partial set.
func (s enrollmentCertSet) complete() bool {
	return s.clientCert != "" && s.clientKey != "" && s.caCert != ""
}

// enrollmentCertSet extracts the certificate material from an approved
// registration. clientKey is sourced from the locally generated CSR keypair
// (ClientKeyPEM), never from the wire response — no client_key field exists on
// the wire to read (Issue #3780).
func (r *RegistrationResponse) enrollmentCertSet() enrollmentCertSet {
	return enrollmentCertSet{
		stewardID:   r.StewardID,
		clientCert:  r.ClientCert,
		clientKey:   r.ClientKeyPEM,
		caCert:      r.CACert,
		issuerChain: r.IssuerChain,
	}
}

// enrollmentCertSet extracts the certificate material from a claimed status
// poll. clientKey is sourced from the locally generated CSR keypair
// (ClientKeyPEM), never from the wire response (Issue #3780).
func (r *RegistrationStatusResponse) enrollmentCertSet() enrollmentCertSet {
	return enrollmentCertSet{
		stewardID:   r.StewardID,
		clientCert:  r.ClientCert,
		clientKey:   r.ClientKeyPEM,
		caCert:      r.CACert,
		issuerChain: r.IssuerChain,
	}
}

// verifyEnrollmentCertSet checks that the certificate material really is a freshly
// issued steward identity from the CA the same exchange presented, rather than any
// well-formed JSON body that happens to reach the client. It proves three things:
//
//  1. The client certificate and private key are a usable pair (the steward can
//     actually authenticate with what it was handed).
//  2. The leaf chains to the CA certificate delivered alongside it — by way of any
//     delivered issuerChain, when the issuing CA is an intermediate (Issue #3778)
//     — is currently within its validity window, and carries the client-auth EKU.
//  3. Nothing is missing — a partial set fails rather than half-verifying.
//
// It deliberately does not attempt to prove the CA is a *different* cluster's CA:
// the registration response carries no cluster identity, and inventing one here
// would be a controller-side protocol change (out of scope for #3437).
func verifyEnrollmentCertSet(set enrollmentCertSet) error {
	return verifyCertSet(set, false)
}

// issueBackdating is how far before its issue a certificate becomes valid
// (clockSkewAllowance in pkg/cert).
const issueBackdating = 5 * time.Minute

// VerifyClientCertRoot requires clientCert to be issued for clientKey and to chain to
// caCert, directly or through issuerChain. Any failure is ErrControllerRootRefused.
// A device clock that is slow does not change which root issued a certificate, so
// the earliest time of the check is the time of issue.
func VerifyClientCertRoot(clientCert, clientKey, issuerChain, caCert string) error {
	set := enrollmentCertSet{clientCert: clientCert, clientKey: clientKey, issuerChain: issuerChain, caCert: caCert}
	if err := verifyCertSet(set, true); err != nil {
		return fmt.Errorf("%w: %v", ErrControllerRootRefused, err)
	}
	return nil
}

// verifyCertSet verifies set at the current time. With fromIssue it takes the time
// the client certificate was issued when the clock of the device is behind it.
func verifyCertSet(set enrollmentCertSet, fromIssue bool) error {
	if !set.complete() {
		return fmt.Errorf("enrollment response carries no complete certificate set")
	}

	if _, err := cert.LoadTLSCertificate([]byte(set.clientCert), []byte(set.clientKey)); err != nil {
		return fmt.Errorf("enrollment client certificate and key are not a usable pair: %w", err)
	}

	leaf, err := cert.ParseCertificateFromPEM([]byte(set.clientCert))
	if err != nil {
		return fmt.Errorf("parse enrollment client certificate: %w", err)
	}

	roots, err := cert.CertPoolFromPEM([]byte(set.caCert))
	if err != nil {
		return fmt.Errorf("build verification pool from enrollment CA certificate: %w", err)
	}

	verifyOpts := x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if issued := leaf.NotBefore.Add(issueBackdating); fromIssue && time.Now().Before(issued) {
		verifyOpts.CurrentTime = issued
	}
	if set.issuerChain != "" {
		intermediates, err := cert.CertPoolFromPEM([]byte(set.issuerChain))
		if err != nil {
			return fmt.Errorf("build intermediate pool from enrollment issuer chain: %w", err)
		}
		verifyOpts.Intermediates = intermediates
	}

	if _, err := leaf.Verify(verifyOpts); err != nil {
		return fmt.Errorf("enrollment client certificate does not chain to the enrollment CA: %w", err)
	}

	return nil
}

// resetFenceRatchetOnEnrollment clears the persisted Raft-term fence ratchet after a
// steward enrollment into a controller cluster completes, so a legitimate cluster
// rebuild (which restarts Raft terms at 1) does not permanently lock the steward out.
//
// The reset is conditional, not a proxy for ClearRatchet: it runs only after
// verifyEnrollmentCertSet accepts the certificate set the enrollment exchange
// returned. A response that carries no certificate set, a mismatched key pair, or a
// leaf that does not chain to the delivered CA leaves the persisted fence untouched
// and returns an error.
//
// The function is unexported on purpose. Its two call sites are the enrollment
// completions in this file — Register's HTTP 200 branch and PollStatus's claimed
// branch — and the Go compiler, not a convention, is what keeps every other package
// (features/steward/client, the command-receive path, above all) from calling it. The
// AST-walk test in architecture_test.go covers the underlying ClearRatchet method and
// this function's name for both packages and any future re-export.
//
// This verification establishes that the certificate set came from the CA the
// enrollment exchange presented. Which CA that may be is decided before it, in
// completeEnrollment: a steward that is pinned to a controller root takes only that
// root, and a first enrollment takes the CA its configured trust source allows. See
// docs/architecture/steward-operating-model.md §Fencing-Token Command Fence.
func resetFenceRatchetOnEnrollment(r *stewardconfig.FenceRatchet, set enrollmentCertSet) error {
	if err := verifyEnrollmentCertSet(set); err != nil {
		return fmt.Errorf("fence ratchet retained: %w", err)
	}
	if r == nil {
		// No durable ratchet configured (CertStoreDir unset): nothing to clear.
		return nil
	}
	return r.ClearRatchet()
}

// completeEnrollment accepts the certificate set of a completed enrollment and
// clears the term fence. For a steward that is pinned to a controller root it first
// requires the set to name that root and to chain to it, so a refused response
// clears nothing. A set without a client key is left to the caller, which cannot
// use it.
func (c *HTTPClient) completeEnrollment(set enrollmentCertSet) error {
	if c.checkRoot != nil {
		if err := c.checkRoot(set.caCert); err != nil {
			if errors.Is(err, ErrControllerRootRefused) {
				return err
			}
			return fmt.Errorf("%w: %v", ErrControllerRootRefused, err)
		}
		if set.clientKey != "" {
			if err := VerifyClientCertRoot(set.clientCert, set.clientKey, set.issuerChain, set.caCert); err != nil {
				return err
			}
		}
	}
	c.resetFenceRatchetForEnrollment(set)
	return nil
}

// resetFenceRatchetForEnrollment is the wiring between an enrollment completion and
// the reset. It is a no-op when the client owns no durable ratchet or when the
// response carried no certificate set, and it never fails the enrollment: a
// verification failure leaves the fence in place (fail-closed) and is logged.
func (c *HTTPClient) resetFenceRatchetForEnrollment(set enrollmentCertSet) {
	if c.fenceRatchet == nil || !set.complete() {
		return
	}

	if err := resetFenceRatchetOnEnrollment(c.fenceRatchet, set); err != nil {
		c.logger.Warn("Raft-term fence ratchet not reset: enrollment certificate set failed verification",
			"steward_id", logging.SanitizeLogValue(set.stewardID),
			"error", logging.SanitizeLogValue(err.Error()))
		return
	}

	c.logger.Info("Raft-term fence ratchet cleared after verified enrollment",
		"steward_id", logging.SanitizeLogValue(set.stewardID))
}
