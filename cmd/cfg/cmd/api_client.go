// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cfgis/cfgms/pkg/cert"
	"github.com/cfgis/cfgms/pkg/session/dpop"
)

// Exact warning and confirmation text — referenced by tests for wording match.
const tlsInsecureMTLSWarning = "Warning: --tls-insecure: server certificate is not verified." +
	" mTLS client credential cannot be stolen or replayed (content exposure only).\n"

const tlsInsecureSessionWarning = "Warning: --tls-insecure: server certificate is not verified." +
	" Session token is a replayable bearer credential — a MITM who captures it can replay it against the real controller.\n"

const tlsInsecureConfirmPrompt = "Type 'I understand the risk' to proceed: "

const tlsInsecureConfirmPhrase = "I understand the risk"

// tlsInsecureWriter is the output sink for TLS-insecure warnings and prompts.
// Overridable in tests; defaults to stderr.
var tlsInsecureWriter io.Writer = os.Stderr

// tlsInsecureReader is the input source for TLS-insecure typed confirmation.
// Overridable in tests; defaults to stdin.
var tlsInsecureReader io.Reader = os.Stdin

// isTTYFn reports whether the process stdin is an interactive terminal.
// Overridable in tests.
var isTTYFn = func() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// requireTLSInsecureForSession prompts for confirmation before connecting with a
// plain bearer session token over a connection whose server certificate is not verified.
//
// On a TTY: prints the warning and prompts for tlsInsecureConfirmPhrase.
// Non-interactive: requires CFGMS_TLS_INSECURE_CONFIRM=yes.
// Returns an error if confirmation is denied or unavailable.
func requireTLSInsecureForSession() error {
	_, _ = fmt.Fprint(tlsInsecureWriter, tlsInsecureSessionWarning)
	if isTTYFn() {
		_, _ = fmt.Fprint(tlsInsecureWriter, tlsInsecureConfirmPrompt)
		scanner := bufio.NewScanner(tlsInsecureReader)
		if !scanner.Scan() || strings.TrimSpace(scanner.Text()) != tlsInsecureConfirmPhrase {
			return fmt.Errorf("--tls-insecure with a session token requires typing %q to proceed", tlsInsecureConfirmPhrase)
		}
		return nil
	}
	if os.Getenv("CFGMS_TLS_INSECURE_CONFIRM") != "yes" {
		return fmt.Errorf("--tls-insecure with a session token requires CFGMS_TLS_INSECURE_CONFIRM=yes in non-interactive mode")
	}
	return nil
}

// APIClient provides HTTP client functionality for communicating with the controller API
type APIClient struct {
	baseURL     string
	bearerToken string
	// sessionToken is the token of a device-bound bearer session (APIClientConfig.SessionToken).
	sessionToken string
	// deviceKey signs the DPoP proof of every request; swapped when the client adopts
	// another stored session. Nil on a client that sends no proofs.
	deviceKey atomic.Pointer[deviceKey]
	// clock is the controller's clock minus this host's, as last learned.
	clock            clockState
	webSession       bool       // cookie-session mode (APIClientConfig.WebSession)
	csrfMu           sync.Mutex // guards csrfToken: several goroutines may share one client
	csrfToken        string     // sent as X-CSRF-Token on unsafe methods in web-session mode
	httpClient       *http.Client
	onTokenRenewed   func(newToken string) error
	onUnauthorized   func() (*APIClient, error)
	onStepUpRequired func(wwwAuthenticate, method, path string, bodyBytes []byte) (presenceToken string, err error)

	onSessionCookieRotated  func(newValue string) error
	beforeWebSessionRequest func()
	webSessionRecovery      []func(code string) bool
	// undecidedWarned holds the undecided-stewards warnings already printed.
	undecidedWarned sync.Map
	// recoveryMu serialises every step that may replace the session the client holds:
	// the read before a request and the recovery steps after a 401.
	recoveryMu   sync.Mutex
	failedCookie string // cookie of the request a running recovery step is for; guarded by recoveryMu

	// sessionGate is held shared by a request from the moment its credentials are read
	// until its response has reached the cookie jar, and exclusively by adoptWebSession
	// when it replaces the session by another one. The late answer of a request sent
	// under the replaced session can then never put that session's rotated cookie
	// beside the new session's CSRF token.
	sessionGate sync.RWMutex

	heldMu sync.Mutex
	// heldCookies is every session cookie value the jar has held, as its SHA-256 digest
	// (a rotated-away value stays out of memory): seeded or adopted (adoptWebSession) or
	// received in a response (send). A request can carry no other value, so this is
	// every value the client has sent or received. One digest is added per rotation for
	// the life of the client. Guarded by heldMu.
	heldCookies map[[sha256.Size]byte]struct{}
}

// BaseURL returns the controller URL this client is configured against, so a
// step-up handler (the CLI presence relay, Issue #4287) can build the confirmation
// page URL without threading the controller URL through separately.
func (c *APIClient) BaseURL() string { return c.baseURL }

// APIClientConfig contains configuration for creating an API client
type APIClientConfig struct {
	BaseURL string
	// BearerToken is sent as "Authorization: Bearer <token>". It carries a one-time
	// credential of a sign-in flow (the verifier of a cli-login collect, an enrolment
	// token, a credential-request collect secret) — never a session token, which goes
	// in SessionToken, and never an API key; the cfg CLI accepts only mTLS-bundle or
	// session credentials (Issue #3688).
	BearerToken string
	// SessionToken is the token of a device-bound bearer session. It is sent as
	// "Authorization: DPoP <token>" and requires DeviceKey; NewAPIClient refuses one
	// without the other, so no client can send a session token without a proof
	// (ADR-014 Amendment 1). It is mutually exclusive with BearerToken and WebSession.
	SessionToken string
	// DeviceKey is the key the client's session is bound to, or the key a sign-in
	// binds its new session to. When set, every request of the client carries a DPoP
	// proof made with it. Required with SessionToken and with WebSession.
	DeviceKey *deviceKey
	// ClockOffset is the controller's clock minus this host's clock as last learned;
	// proofs are made on the controller's time. OnClockOffset, when set, is called
	// with the new value when a controller response shows it has changed by more than
	// a second, so the caller can keep it beside the session.
	ClockOffset   time.Duration
	OnClockOffset func(offset time.Duration)
	CACertPEM     []byte // CA certificate for server verification (nil to skip verification)
	ClientCertPEM []byte // Client certificate for mTLS authentication
	ClientKeyPEM  []byte // Client private key for mTLS authentication
	TLSInsecure   bool   // Skip TLS verification (development only)
	ServerName    string // Server name for TLS verification (extracted from URL if empty)

	// WebSession selects the web-session mode: the client holds an in-memory cookie
	// jar (the jar itself is never written anywhere; storing a session in the OS
	// keychain is the caller's job, see authenticatorSession) and sends the session's CSRF token as X-CSRF-Token on
	// unsafe methods. It is mutually exclusive with BearerToken and a client
	// certificate, requires an https BaseURL, and refuses TLSInsecure: a session
	// cookie is a replayable credential and must only go to a TLS-verified
	// controller. Redirects are not followed, so neither the cookies nor the CSRF
	// header can be forwarded to another host. The login ceremony that produces the
	// session lives in authenticator_login.go.
	WebSession bool

	// WebSessionCookie and WebCSRFToken seed the cookie jar with a stored web session
	// (the session and CSRF cookies, Secure, Path "/", for BaseURL) and set the CSRF
	// header token. Both or neither; WebSession only.
	WebSessionCookie string
	WebCSRFToken     string

	// OnSessionCookieRotated is called after a response that sets the session cookie
	// to a new, non-clearing value. Its error never fails the request (best-effort
	// write-back). WebSession only.
	OnSessionCookieRotated func(newValue string) error

	// BeforeWebSessionRequest is called before each request is built: the first send,
	// a re-send after recovery and a step-up replay alike. The holder of a session that
	// other cfg processes share uses it to take over a newer session from the store
	// before the request carries an older one. It runs under the lock of the recovery
	// steps, so it must not send a request through this client. WebSession only.
	BeforeWebSessionRequest func()

	// WebSessionRecovery is the ordered list of steps run in web-session mode on a 401
	// (no CFGMS-StepUp) whose API error code says the session is not valid
	// (webSessionInvalidCode); any other 401 is returned to the caller unchanged. A
	// step receives that code and returns true when the client now holds a different
	// session; the request is then sent once more. Each step runs at most once per
	// request. WebSession only.
	WebSessionRecovery []func(code string) bool

	// OnTokenRenewed is called after each response when the server issues a renewed
	// session token via the X-Session-Token response header. Nil = no-op.
	// Errors from this callback are ignored (best-effort write-back).
	OnTokenRenewed func(newToken string) error

	// OnUnauthorized is called when the server returns 401 and may return a
	// fallback APIClient to retry the request with. Nil = no fallback.
	// When the fallback client is non-nil the request is retried once and the
	// message "session expired or revoked — falling back to bundle auth" is
	// printed to stderr.
	OnUnauthorized func() (*APIClient, error)

	// OnStepUpRequired is called when the server returns 401 with
	// WWW-Authenticate: CFGMS-StepUp, indicating that the current assurance level
	// is insufficient for the requested action. This is distinct from a plain
	// session-expired 401 (no CFGMS-StepUp header), which routes to OnUnauthorized.
	//
	// The callback receives the full WWW-Authenticate header value, plus the method,
	// path and (already-buffered) body of the request that triggered the challenge —
	// the CLI presence relay (Issue #4287) needs all three to lodge a presence
	// request bound to the exact pending action. It should:
	//   - Return a non-empty presence token on success (causes the original request
	//     to be retried with X-Presence-Token).
	//   - Return an error when the step-up cannot be completed (e.g., non-interactive
	//     environment, unsupported assurance elevation).
	//
	// Nil = 401 with CFGMS-StepUp header is returned to the caller unchanged.
	OnStepUpRequired func(wwwAuthenticate, method, path string, bodyBytes []byte) (presenceToken string, err error)
}

// APITokenCreateRequest represents the request body for creating a registration token
type APITokenCreateRequest struct {
	TenantID      string `json:"tenant_id"`
	ControllerURL string `json:"controller_url"`
	Group         string `json:"group,omitempty"`
	ExpiresIn     string `json:"expires_in,omitempty"`
}

// APITokenResponse represents a registration token in API responses
type APITokenResponse struct {
	Token         string  `json:"token"`
	TenantID      string  `json:"tenant_id"`
	ControllerURL string  `json:"controller_url"`
	Group         string  `json:"group,omitempty"`
	CreatedAt     string  `json:"created_at"`
	ExpiresAt     *string `json:"expires_at,omitempty"`
	Revoked       bool    `json:"revoked"`
	RevokedAt     *string `json:"revoked_at,omitempty"`
}

// TokenListResponse represents a list of tokens from the API
type APITokenListResponse struct {
	Tokens []APITokenResponse `json:"tokens"`
	Total  int                `json:"total"`
}

// NewAPIClient creates a new API client with the given configuration
// Uses pkg/cert for TLS configuration to comply with central provider patterns
func NewAPIClient(cfg *APIClientConfig) (*APIClient, error) {
	if cfg == nil {
		return nil, fmt.Errorf("config cannot be nil")
	}

	if err := validateWebSessionConfig(cfg); err != nil {
		return nil, err
	}
	if err := validateDeviceKeyConfig(cfg); err != nil {
		return nil, err
	}

	tlsConfig, err := buildClientTLSConfig(cfg)
	if err != nil {
		return nil, err
	}

	httpClient := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsConfig,
		},
	}
	if cfg.WebSession {
		jar, jarErr := cookiejar.New(nil)
		if jarErr != nil {
			return nil, fmt.Errorf("failed to create session cookie jar: %w", jarErr)
		}
		httpClient.Jar = jar
		httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}

	client := &APIClient{
		baseURL:                 cfg.BaseURL,
		bearerToken:             cfg.BearerToken,
		sessionToken:            cfg.SessionToken,
		webSession:              cfg.WebSession,
		onTokenRenewed:          cfg.OnTokenRenewed,
		onUnauthorized:          cfg.OnUnauthorized,
		onStepUpRequired:        cfg.OnStepUpRequired,
		onSessionCookieRotated:  cfg.OnSessionCookieRotated,
		beforeWebSessionRequest: cfg.BeforeWebSessionRequest,
		webSessionRecovery:      cfg.WebSessionRecovery,
		httpClient:              httpClient,
	}
	if cfg.DeviceKey != nil {
		client.setDeviceKey(cfg.DeviceKey)
		client.clock = clockState{offset: cfg.ClockOffset, notify: cfg.OnClockOffset}
		httpClient.Transport = &dpopTransport{base: httpClient.Transport, client: client}
	}
	if cfg.WebSessionCookie != "" {
		client.adoptWebSession(cfg.WebSessionCookie, cfg.WebCSRFToken)
	}
	return client, nil
}

// buildClientTLSConfig builds the TLS configuration for cfg using pkg/cert.
func buildClientTLSConfig(cfg *APIClientConfig) (*tls.Config, error) {
	if cfg.TLSInsecure {
		return insecureClientTLSConfig(cfg)
	}
	return verifiedClientTLSConfig(cfg)
}

// insecureClientTLSConfig skips server certificate verification (development only).
// When client certs are provided (mTLS), they are still included so the server can
// authenticate the client; server-side auth is unaffected by InsecureSkipVerify.
func insecureClientTLSConfig(cfg *APIClientConfig) (*tls.Config, error) {
	// #nosec G402 - InsecureSkipVerify explicitly requested via --tls-insecure flag
	var insecureCfg tls.Config
	insecureCfg.MinVersion = tls.VersionTLS12
	insecureCfg.InsecureSkipVerify = true // #nosec G402
	if cfg.ServerName != "" {
		insecureCfg.ServerName = cfg.ServerName
	}
	if cfg.ClientCertPEM != nil && cfg.ClientKeyPEM != nil {
		_, _ = fmt.Fprint(tlsInsecureWriter, tlsInsecureMTLSWarning)
		clientCert, certErr := tls.X509KeyPair(cfg.ClientCertPEM, cfg.ClientKeyPEM)
		if certErr != nil {
			return nil, fmt.Errorf("failed to load client certificate: %w", certErr)
		}
		insecureCfg.Certificates = []tls.Certificate{clientCert}
	}
	return &insecureCfg, nil
}

// verifiedClientTLSConfig verifies the server against the CA certificate (or the
// system pool when none is given), with mutual TLS when a client certificate is set.
func verifiedClientTLSConfig(cfg *APIClientConfig) (*tls.Config, error) {
	if cfg.ClientCertPEM != nil && cfg.ClientKeyPEM != nil {
		tlsConfig, err := cert.CreateClientTLSConfig(cfg.ClientCertPEM, cfg.ClientKeyPEM, cfg.CACertPEM, cfg.ServerName, tls.VersionTLS12)
		if err != nil {
			return nil, fmt.Errorf("failed to create mTLS config: %w", err)
		}
		return tlsConfig, nil
	}
	// Server-auth only: CA cert when given, else the system CA pool.
	tlsConfig, err := cert.CreateClientTLSConfig(nil, nil, cfg.CACertPEM, cfg.ServerName, tls.VersionTLS12)
	if err != nil {
		return nil, fmt.Errorf("failed to create TLS config: %w", err)
	}
	return tlsConfig, nil
}

// validateWebSessionConfig refuses a web-session configuration that would weaken
// the credential: a second credential, an unverified server or a non-https URL, and
// web-session fields without WebSession or a half-seeded session.
func validateWebSessionConfig(cfg *APIClientConfig) error {
	if err := validateWebSessionFields(cfg); err != nil {
		return err
	}
	if !cfg.WebSession {
		return nil
	}
	if cfg.BearerToken != "" || cfg.ClientCertPEM != nil || cfg.ClientKeyPEM != nil {
		return fmt.Errorf("a web session cannot be combined with another credential: provide exactly one credential")
	}
	if cfg.TLSInsecure {
		return fmt.Errorf("a web session is never used over an unverified TLS connection")
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return fmt.Errorf("a web session requires an https controller URL")
	}
	return nil
}

// validateDeviceKeyConfig refuses a configuration that could send a session without a
// proof or with a second credential. A session token and a web session need the device
// key; a session token excludes every other credential. A key alone (a sign-in over
// mTLS, the verifier of a cli-login collect, a cli-login lodge) is allowed.
func validateDeviceKeyConfig(cfg *APIClientConfig) error {
	if cfg.WebSession && cfg.DeviceKey == nil {
		return fmt.Errorf("a web session requires a device key: it cannot be used without a proof")
	}
	if cfg.SessionToken == "" {
		return nil
	}
	if cfg.DeviceKey == nil {
		return fmt.Errorf("a session token requires a device key: it cannot be sent without a proof")
	}
	if cfg.BearerToken != "" || cfg.WebSession || cfg.ClientCertPEM != nil || cfg.ClientKeyPEM != nil {
		return fmt.Errorf("a session token cannot be combined with another credential: provide exactly one credential")
	}
	return nil
}

// validateWebSessionFields refuses the web-session-only fields without WebSession and
// one session seed without the other.
func validateWebSessionFields(cfg *APIClientConfig) error {
	used := cfg.WebSessionCookie != "" || cfg.WebCSRFToken != "" ||
		cfg.OnSessionCookieRotated != nil || cfg.BeforeWebSessionRequest != nil ||
		len(cfg.WebSessionRecovery) > 0
	if used && !cfg.WebSession {
		return fmt.Errorf("web-session settings require a web session")
	}
	if (cfg.WebSessionCookie == "") != (cfg.WebCSRFToken == "") {
		return fmt.Errorf("a stored web session needs both its session cookie and its CSRF token")
	}
	return nil
}

// unsafeMethod reports whether method is subject to the controller's CSRF check:
// every method other than GET and HEAD.
func unsafeMethod(method string) bool {
	return method != http.MethodGet && method != http.MethodHead
}

// CreateToken creates a new registration token via the controller API
func (c *APIClient) CreateToken(ctx context.Context, req *APITokenCreateRequest) (*APITokenResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "POST", "/api/v1/registration/tokens", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated {
		return nil, c.parseError(resp)
	}

	var tokenResp APITokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &tokenResp, nil
}

// ListTokens lists registration tokens via the controller API
func (c *APIClient) ListTokens(ctx context.Context, tenantID string) (*APITokenListResponse, error) {
	path := "/api/v1/registration/tokens"
	if tenantID != "" {
		path += "?tenant_id=" + tenantID
	}

	resp, err := c.doRequest(ctx, "GET", path, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var listResp APITokenListResponse
	if err := json.NewDecoder(resp.Body).Decode(&listResp); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &listResp, nil
}

// GetToken retrieves a specific token via the controller API
func (c *APIClient) GetToken(ctx context.Context, tokenStr string) (*APITokenResponse, error) {
	resp, err := c.doRequest(ctx, "GET", "/api/v1/registration/tokens/"+tokenStr, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var tokenResp APITokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &tokenResp, nil
}

// DeleteToken deletes a token via the controller API
func (c *APIClient) DeleteToken(ctx context.Context, tokenStr string) error {
	resp, err := c.doRequest(ctx, "DELETE", "/api/v1/registration/tokens/"+tokenStr, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return c.parseError(resp)
	}

	return nil
}

// RevokeToken revokes a token via the controller API
func (c *APIClient) RevokeToken(ctx context.Context, tokenStr string) (*APITokenResponse, error) {
	resp, err := c.doRequest(ctx, "POST", "/api/v1/registration/tokens/"+tokenStr+"/revoke", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var tokenResp APITokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &tokenResp, nil
}

// APIRotateTokenRequest is the optional request body for the rotate endpoint.
type APIRotateTokenRequest struct {
	Group string `json:"group,omitempty"`
}

// RotateToken atomically revokes all prior tokens for a tenant+group and returns the new token.
func (c *APIClient) RotateToken(ctx context.Context, tenantID, group string) (*APITokenResponse, error) {
	req := &APIRotateTokenRequest{Group: group}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "POST", "/api/v1/registration/tokens/"+tenantID+"/rotate", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated {
		return nil, c.parseError(resp)
	}

	var tokenResp APITokenResponse
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}

	return &tokenResp, nil
}

// APIPendingRegistration represents a quarantined steward awaiting approval in API responses.
type APIPendingRegistration struct {
	PendingID    string    `json:"pending_id"`
	StewardID    string    `json:"steward_id"`
	TenantID     string    `json:"tenant_id"`
	SourceIP     string    `json:"source_ip"`
	RDNS         string    `json:"rdns,omitempty"` // populated by CLI at display time via net.LookupAddr
	CloneOf      string    `json:"clone_of,omitempty"`
	RegisteredAt time.Time `json:"registered_at"`
}

// ListPendingRegistrations lists quarantined stewards awaiting admin approval.
func (c *APIClient) ListPendingRegistrations(ctx context.Context) ([]APIPendingRegistration, error) {
	pending, _, err := c.ListPendingRegistrationsWithHTTPStatus(ctx)
	return pending, err
}

// ListPendingRegistrationsWithHTTPStatus lists quarantined stewards awaiting admin
// approval, returning the HTTP status code alongside the result. Callers that need
// to distinguish a permission denial (403, caller lacks registration:list-pending)
// from other failures without parsing the error string should use this variant.
func (c *APIClient) ListPendingRegistrationsWithHTTPStatus(ctx context.Context) ([]APIPendingRegistration, int, error) {
	resp, err := c.doRequest(ctx, "GET", "/api/v1/registration/pending", nil)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, c.parseError(resp)
	}

	var pending []APIPendingRegistration
	if err := json.NewDecoder(resp.Body).Decode(&pending); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("failed to decode response: %w", err)
	}

	return pending, resp.StatusCode, nil
}

// ApproveRegistration approves a quarantined steward registration by pending_id.
func (c *APIClient) ApproveRegistration(ctx context.Context, pendingID string) error {
	resp, err := c.doRequest(ctx, "POST", "/api/v1/registration/"+pendingID+"/approve", nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return c.parseError(resp)
	}

	return nil
}

// DenyRegistration denies a quarantined steward registration by pending_id with an optional reason.
func (c *APIClient) DenyRegistration(ctx context.Context, pendingID, reason string) error {
	body, err := json.Marshal(struct {
		Reason string `json:"reason,omitempty"`
	}{Reason: reason})
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "POST", "/api/v1/registration/"+pendingID+"/deny", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return c.parseError(resp)
	}

	return nil
}

// ApproveAllRegistrations approves all pending registrations and returns the count of newly approved.
func (c *APIClient) ApproveAllRegistrations(ctx context.Context) (int, error) {
	resp, err := c.doRequest(ctx, "POST", "/api/v1/registration/approve-all", nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return 0, c.parseError(resp)
	}

	var result struct {
		Approved int `json:"approved"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return 0, fmt.Errorf("failed to decode response: %w", err)
	}
	return result.Approved, nil
}

// ApproveByCIDR approves pending registrations whose source IP falls within the given CIDR.
func (c *APIClient) ApproveByCIDR(ctx context.Context, cidr string) (int, error) {
	body, err := json.Marshal(struct {
		CIDR string `json:"cidr"`
	}{CIDR: cidr})
	if err != nil {
		return 0, fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "POST", "/api/v1/registration/approve-by-cidr", bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return 0, c.parseError(resp)
	}

	var result struct {
		Approved int `json:"approved"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return 0, fmt.Errorf("failed to decode response: %w", err)
	}
	return result.Approved, nil
}

// AddIPTrust adds a trusted CIDR range for a tenant (pre-seeded by default).
func (c *APIClient) AddIPTrust(ctx context.Context, tenantID, cidr string) error {
	body, err := json.Marshal(struct {
		TenantID  string `json:"tenant_id"`
		CIDR      string `json:"cidr"`
		PreSeeded bool   `json:"pre_seeded"`
	}{TenantID: tenantID, CIDR: cidr, PreSeeded: true})
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "POST", "/api/v1/registration/ip-trust", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return c.parseError(resp)
	}
	return nil
}

// RevokeIPTrust revokes a trusted CIDR range for a tenant.
func (c *APIClient) RevokeIPTrust(ctx context.Context, tenantID, cidr string) error {
	// PathEscape encodes '/' as '%2F' so the CIDR survives as a single path segment;
	// the server uses {cidr:.+} to match the decoded form.
	path := "/api/v1/registration/ip-trust/" + url.PathEscape(tenantID) + "/" + url.PathEscape(cidr)
	resp, err := c.doRequest(ctx, "DELETE", path, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return c.parseError(resp)
	}
	return nil
}

// Get performs an HTTP GET request and returns the response.
// Callers are responsible for closing resp.Body.
func (c *APIClient) Get(ctx context.Context, path string) (*http.Response, error) {
	return c.doRequest(ctx, "GET", path, nil)
}

// doRequest performs an HTTP request with authentication
func (c *APIClient) doRequest(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
	return c.doRequestWithContentType(ctx, method, path, body, "application/json")
}

// doRequestWithContentType performs an HTTP request with the specified Content-Type.
// The path argument must already be percent-encoded (e.g. via url.PathEscape) and
// may include a query string (e.g. "/api/v1/foo?bar=baz").
//
// Go's http.NewRequestWithContext normalizes percent-encoded slashes (%2F → /)
// in path segments when it re-parses the URL string.  To prevent this we build
// the request URL manually: parse the base URL, split path from query, apply the
// pre-encoded path via RawPath, and restore RawPath after NewRequestWithContext.
func (c *APIClient) doRequestWithContentType(ctx context.Context, method, path string, body io.Reader, contentType string) (*http.Response, error) {
	// Buffer the body so it can be replayed on a 401 fallback retry.
	var bodyBytes []byte
	if body != nil {
		var err error
		bodyBytes, err = io.ReadAll(body)
		if err != nil {
			return nil, fmt.Errorf("failed to buffer request body: %w", err)
		}
	}
	return c.execRequest(ctx, method, path, bodyBytes, contentType, true, "")
}

// apiRequest is a buffered request that can be sent again on a retry.
type apiRequest struct {
	method, path, contentType string
	body                      []byte
}

// execRequest is the inner send-and-receive loop shared by doRequestWithContentType
// and the 401-fallback retry path. allowFallback prevents infinite recursion.
// presenceToken, when non-empty, is attached as X-Presence-Token (step-up retry path).
func (c *APIClient) execRequest(ctx context.Context, method, path string, bodyBytes []byte, contentType string, allowFallback bool, presenceToken string) (*http.Response, error) {
	r := apiRequest{method: method, path: path, contentType: contentType, body: bodyBytes}
	resp, sentCookie, err := c.send(ctx, r, presenceToken)
	if err != nil {
		return nil, err
	}
	if allowFallback && resp.StatusCode == http.StatusUnauthorized {
		return c.handleUnauthorized(ctx, resp, r, sentCookie)
	}
	return resp, nil
}

// send runs the read before the request (BeforeWebSessionRequest), then builds and
// sends r once, writes back a renewed bearer token or a rotated session cookie, and
// returns the response with the session cookie value the request was sent with (""
// when the client holds none).
func (c *APIClient) send(ctx context.Context, r apiRequest, presenceToken string) (*http.Response, string, error) {
	if c.beforeWebSessionRequest != nil {
		c.recoveryMu.Lock()
		c.beforeWebSessionRequest()
		c.recoveryMu.Unlock()
	}
	return c.sendHeld(ctx, r, presenceToken)
}

// sendHeld is send without the read before the request: r carries the session the
// client holds now and no other. The logout uses it, so that it ends exactly the
// session it was given.
func (c *APIClient) sendHeld(ctx context.Context, r apiRequest, presenceToken string) (*http.Response, string, error) {
	resp, sentCookie, sentCSRF, err := c.exchange(ctx, r, presenceToken)
	if err != nil {
		return nil, "", err
	}

	// Rolling token renewal: persist the rotated token when the server issues one.
	if newToken := resp.Header.Get("X-Session-Token"); newToken != "" && c.onTokenRenewed != nil {
		_ = c.onTokenRenewed(newToken) // best-effort; never fail the request
	}
	c.noteSessionCookieRotation(resp, sentCookie, sentCSRF)
	c.warnUndecidedStewards(resp)
	return resp, sentCookie, nil
}

// exchange builds r and sends it once under the shared session gate, and returns the
// response with the session cookie value and CSRF token the request was sent with.
func (c *APIClient) exchange(ctx context.Context, r apiRequest, presenceToken string) (resp *http.Response, sentCookie, sentCSRF string, err error) {
	c.sessionGate.RLock()
	defer c.sessionGate.RUnlock()
	req, err := c.buildRequest(ctx, r, presenceToken)
	if err != nil {
		return nil, "", "", err
	}
	sentCookie, sentCSRF = c.sessionCookie(), c.webCSRF()
	resp, err = c.httpClient.Do(req) // #nosec G704 — see buildRequest
	return resp, sentCookie, sentCSRF, err
}

// buildRequest builds the HTTP request for r with the client's credential headers.
//
// Go's http.NewRequestWithContext normalizes percent-encoded slashes (%2F → /) in path
// segments when it re-parses the URL string, so the request URL is built manually: the
// pre-encoded path is applied via RawPath, which is restored after the request is built.
func (c *APIClient) buildRequest(ctx context.Context, r apiRequest, presenceToken string) (*http.Request, error) {
	base, err := url.Parse(c.baseURL)
	if err != nil {
		return nil, fmt.Errorf("failed to parse base URL: %w", err)
	}

	// Split path from query string — only the path portion needs RawPath treatment.
	rawPath, rawQuery, _ := strings.Cut(r.path, "?")
	if err := checkRequestPath(rawPath); err != nil {
		return nil, err
	}

	// Decode the path-only portion so we can set both Path and RawPath correctly.
	// url.URL.RequestURI() uses RawPath when set (and when it differs from the
	// escaped form of Path), which is exactly what we need to preserve %2F.
	decodedPath, _ := url.PathUnescape(rawPath) // checkRequestPath has refused a path that does not decode
	base.Path = base.Path + decodedPath
	base.RawPath = base.RawPath + rawPath
	base.RawQuery = rawQuery

	var bodyReader io.Reader
	if r.body != nil {
		bodyReader = bytes.NewReader(r.body)
	}

	// #nosec G704 — SSRF FP: this is an admin CLI tool; the base URL is set by the
	// operator via --url / CFGMS_API_URL or the admin bundle (operator-controlled config).
	// No user-supplied tainted input reaches this URL construction path.
	req, err := http.NewRequestWithContext(ctx, r.method, base.String(), bodyReader)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	// NewRequestWithContext re-parses the URL string and may normalise %2F.
	// Restore our pre-encoded RawPath so the HTTP client sends the correct wire path.
	req.URL.RawPath = base.RawPath

	req.Header.Set("Content-Type", r.contentType)
	req.Header.Set("Accept", "application/json")
	for name, values := range requestHeadersFrom(ctx) {
		if allowedRequestHeaders[name] {
			req.Header[name] = append([]string(nil), values...)
		}
	}
	c.setCredentialHeaders(req, presenceToken)
	return req, nil
}

// checkRequestPath refuses a path with a "." or ".." component, also one hidden in a
// percent-encoded segment ("%2e%2e", "..%2Fx", "a%5C..%5Cb"): url.PathEscape leaves
// dots alone and the controller decodes and cleans the path, so such a request would
// reach a different route. An encoded "/" by itself is allowed (the IP-trust CIDRs).
func checkRequestPath(rawPath string) error {
	for _, seg := range strings.Split(rawPath, "/") {
		decoded, err := url.PathUnescape(seg)
		if err != nil {
			return fmt.Errorf("request path \"%s\" is not valid percent-encoding; nothing was sent", escapeControl(rawPath))
		}
		for _, part := range strings.FieldsFunc(decoded, func(r rune) bool { return r == '/' || r == '\\' }) {
			if part == "." || part == ".." {
				decodedPath, _ := url.PathUnescape(rawPath)
				return fmt.Errorf("request path \"%s\" has a %q component, which the controller would read as a different path; nothing was sent",
					escapeControl(decodedPath), part)
			}
		}
	}
	return nil
}

// requestHeadersKey is the context key of the extra headers one call sends (X-Justification).
type requestHeadersKey struct{}

// allowedRequestHeaders are the only headers withRequestHeader accepts, canonicalized. A
// credential, session, CSRF, presence or content header is never one of them: those are
// the client's own and are set by buildRequest alone.
var allowedRequestHeaders = map[string]bool{
	http.CanonicalHeaderKey(justificationHeader): true,
}

// withRequestHeader returns ctx carrying the header name: value for the requests made with
// it. buildRequest sets it on every send of the call, so the presence-tap retry and the
// bundle fallback carry it too. A name outside allowedRequestHeaders is refused with an
// error and ctx is returned unchanged, whatever credential the client holds.
func withRequestHeader(ctx context.Context, name, value string) (context.Context, error) {
	canonical := http.CanonicalHeaderKey(name)
	if !allowedRequestHeaders[canonical] {
		return ctx, fmt.Errorf("header %q may not be set on a request by a command", canonical)
	}
	h := requestHeadersFrom(ctx).Clone()
	if h == nil {
		h = http.Header{}
	}
	h.Set(canonical, value)
	return context.WithValue(ctx, requestHeadersKey{}, h), nil
}

// requestHeadersFrom is the extra headers ctx carries, or nil.
func requestHeadersFrom(ctx context.Context) http.Header {
	h, _ := ctx.Value(requestHeadersKey{}).(http.Header)
	return h
}

// isStepUpChallenge reports whether a 401 carries the CFGMS-StepUp scheme.
func isStepUpChallenge(resp *http.Response) bool {
	return strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "CFGMS-StepUp")
}

// handleUnauthorized resolves a 401: a step-up challenge goes to the step-up callback;
// any other 401 goes to web-session recovery (which acts only on a session-invalid
// code), or else to the bearer session's fallback.
func (c *APIClient) handleUnauthorized(ctx context.Context, resp *http.Response, r apiRequest, sentCookie string) (*http.Response, error) {
	if isStepUpChallenge(resp) {
		// Step-up challenge: distinct from a session-expired 401. Only the presence
		// of the CFGMS-StepUp scheme in WWW-Authenticate routes here; plain 401s
		// (session expired/revoked) route to recovery or onUnauthorized below.
		if c.onStepUpRequired != nil {
			return c.handleStepUp(ctx, resp, resp.Header.Get("WWW-Authenticate"), r.method, r.path, r.body, r.contentType)
		}
		return resp, nil
	}
	if c.webSession && len(c.webSessionRecovery) > 0 {
		return c.recoverWebSession(ctx, resp, r, sentCookie)
	}
	// Ordinary 401 (no CFGMS-StepUp header): session expired or revoked.
	// Transparently retry with a bundle-auth client if one is available.
	if c.onUnauthorized != nil {
		fallbackClient, fallbackErr := c.onUnauthorized()
		if fallbackErr == nil && fallbackClient != nil {
			_ = resp.Body.Close()
			fmt.Fprintln(os.Stderr, "session expired or revoked — falling back to bundle auth")
			return fallbackClient.execRequest(ctx, r.method, r.path, r.body, r.contentType, false, "")
		}
	}
	return resp, nil
}

// recoverWebSession runs the recovery steps in order after a 401 without a step-up
// challenge. A 401 whose code does not say that the session is invalid is not about
// the session: it is returned unchanged, at the start and after any re-send. Each
// step that leaves the client holding a different session is followed by one re-send
// of the request; a re-send answered with a session-invalid 401 moves on to the next
// step. When no step is left the last 401 is returned to the caller.
func (c *APIClient) recoverWebSession(ctx context.Context, resp *http.Response, r apiRequest, sentCookie string) (*http.Response, error) {
	for _, step := range c.webSessionRecovery {
		code := peekAPIErrorCode(resp)
		if !webSessionInvalidCode(code) {
			return resp, nil
		}
		if !c.runRecoveryStep(step, code, sentCookie) {
			continue
		}
		_ = resp.Body.Close()
		next, nextCookie, steppedUp, err := c.resendAfterRecovery(ctx, r)
		if err != nil || steppedUp {
			// A presence ceremony ran for this request: its result is final.
			return next, err
		}
		if next.StatusCode != http.StatusUnauthorized || isStepUpChallenge(next) {
			return next, nil
		}
		resp, sentCookie = next, nextCookie
	}
	return resp, nil
}

// peekAPIErrorCode returns the API error code of resp and leaves the body as it was:
// the bytes read are put back in front of the rest. A body whose error envelope does
// not end within maxWebLoginErrorBytes has no code.
func peekAPIErrorCode(resp *http.Response) string {
	head, _ := io.ReadAll(io.LimitReader(resp.Body, maxWebLoginErrorBytes))
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), resp.Body), resp.Body}
	return apiErrorCodeFrom(bytes.NewReader(head))
}

// runRecoveryStep runs step under the recovery lock. When the client already holds a
// different, non-empty session cookie than the failed request was sent with, another
// goroutine recovered (or the session rotated): the request is just sent again. An
// empty cookie is no session at all (a 401 may clear the cookie in the jar), so the
// step runs.
func (c *APIClient) runRecoveryStep(step func(code string) bool, code, sentCookie string) bool {
	c.recoveryMu.Lock()
	defer c.recoveryMu.Unlock()
	if current := c.sessionCookie(); current != "" && current != sentCookie {
		return true
	}
	c.failedCookie = sentCookie
	return step(code)
}

// recoveringFrom returns the session cookie value the failed request was sent with.
// Only valid inside a recovery step, which runs under the recovery lock.
func (c *APIClient) recoveringFrom() string {
	return c.failedCookie
}

// resendAfterRecovery sends r once more. It may still answer a CFGMS-StepUp presence
// challenge through the step-up callback (steppedUp reports it), but never starts
// another recovery round.
func (c *APIClient) resendAfterRecovery(ctx context.Context, r apiRequest) (resp *http.Response, sentCookie string, steppedUp bool, err error) {
	resp, sentCookie, err = c.send(ctx, r, "")
	if err != nil {
		return nil, "", false, err
	}
	if resp.StatusCode == http.StatusUnauthorized && isStepUpChallenge(resp) && c.onStepUpRequired != nil {
		stepped, stepErr := c.handleStepUp(ctx, resp, resp.Header.Get("WWW-Authenticate"), r.method, r.path, r.body, r.contentType)
		return stepped, sentCookie, true, stepErr
	}
	return resp, sentCookie, false, nil
}

// noteSessionCookieRotation records a new session cookie value that resp sets as held
// and calls the rotation callback for it. A clearing cookie (empty value or negative
// MaxAge, as on logout and some 401s) and an unchanged value are no rotation. The
// callback is not called for a response to a request sent before the client adopted
// another session (other CSRF token).
func (c *APIClient) noteSessionCookieRotation(resp *http.Response, sentCookie, sentCSRF string) {
	if !c.webSession {
		return
	}
	notify := c.onSessionCookieRotated != nil && c.webCSRF() == sentCSRF
	for _, ck := range resp.Cookies() {
		if ck.Name != webSessionCookieName || ck.Value == "" || ck.MaxAge < 0 || ck.Value == sentCookie {
			continue
		}
		c.noteHeldSessionCookie(ck.Value)
		if notify {
			_ = c.onSessionCookieRotated(ck.Value) // best-effort; never fail the request
		}
	}
}

// noteHeldSessionCookie records value as a session cookie value the jar has held.
func (c *APIClient) noteHeldSessionCookie(value string) {
	c.heldMu.Lock()
	defer c.heldMu.Unlock()
	if c.heldCookies == nil {
		c.heldCookies = map[[sha256.Size]byte]struct{}{}
	}
	c.heldCookies[sha256.Sum256([]byte(value))] = struct{}{}
}

// heldSessionCookie reports whether the jar has held value as its session cookie at
// any time in the client's life.
func (c *APIClient) heldSessionCookie(value string) bool {
	c.heldMu.Lock()
	defer c.heldMu.Unlock()
	_, held := c.heldCookies[sha256.Sum256([]byte(value))]
	return held
}

// setCredentialHeaders attaches the credential the client holds: the bearer token,
// or in web-session mode the CSRF token on unsafe methods (the session cookie rides
// in the jar), plus the presence token on a step-up retry.
func (c *APIClient) setCredentialHeaders(req *http.Request, presenceToken string) {
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	if c.sessionToken != "" {
		req.Header.Set("Authorization", dpop.AuthScheme+" "+c.sessionToken)
	}
	if csrf := c.webCSRF(); c.webSession && csrf != "" && unsafeMethod(req.Method) {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	if presenceToken != "" {
		req.Header.Set("X-Presence-Token", presenceToken)
	}
}

// handleStepUp resolves a CFGMS-StepUp 401 through the step-up callback and replays
// the request with the token it returns. A tenant-crossing challenge never reaches
// the callback: it is not an assurance level, and its remedy needs the response body.
func (c *APIClient) handleStepUp(ctx context.Context, resp *http.Response, wwwAuth, method, path string, bodyBytes []byte, contentType string) (*http.Response, error) {
	if crossingErr := tenantCrossingStepUpError(wwwAuth, resp); crossingErr != nil {
		return nil, crossingErr
	}
	_ = resp.Body.Close()
	token, stepUpErr := c.onStepUpRequired(wwwAuth, method, path, bodyBytes)
	if stepUpErr != nil {
		return nil, stepUpErr
	}
	if token == "" {
		return nil, fmt.Errorf("step-up required")
	}
	replayed, err := c.execRequest(ctx, method, path, bodyBytes, contentType, false, token)
	if err != nil {
		return nil, err
	}
	// A route checks the tap before the tenant, so the replay can be the crossing
	// challenge: it gets the same remedy as a first answer would.
	if replayed.StatusCode == http.StatusUnauthorized {
		if crossingErr := tenantCrossingStepUpError(replayed.Header.Get("WWW-Authenticate"), replayed); crossingErr != nil {
			return nil, crossingErr
		}
	}
	return replayed, nil
}

// APITenantCreateRequest is the request body for POST /api/v1/tenants.
type APITenantCreateRequest struct {
	ID       string `json:"id,omitempty"`
	Name     string `json:"name,omitempty"`
	ParentID string `json:"parent_id,omitempty"`
}

// APITenantResponse represents a tenant returned by the controller API.
type APITenantResponse struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	ParentID    string            `json:"parent_id,omitempty"`
	Status      string            `json:"status"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	CreatedAt   string            `json:"created_at"`
	UpdatedAt   string            `json:"updated_at"`

	// Boundary rows (ADR-025 Amendment 6): an MSP the caller holds no crossing for.
	Boundary    bool `json:"boundary,omitempty"`
	TechCount   int  `json:"tech_count,omitempty"`
	DeviceCount int  `json:"device_count,omitempty"`
	ClientCount int  `json:"client_count,omitempty"`
}

// ErrTenantAlreadyExists is returned by CreateTenantViaAPI when the server responds HTTP 409.
var ErrTenantAlreadyExists = fmt.Errorf("tenant already exists")

// ErrTopLevelTenantExists is returned by CreateTenantViaAPI when the controller
// refuses a tenant with no parent because the deployment already has its single
// top-level tenant (Issue #4542). Unlike ErrTenantAlreadyExists it is not
// idempotent success: the requested tenant was not created.
var ErrTopLevelTenantExists = fmt.Errorf("a top-level tenant already exists; create the tenant with --parent")

// CreateTenantViaAPI creates a tenant via the controller REST API.
// Returns ErrTenantAlreadyExists when the server responds HTTP 409 because the
// tenant exists (idempotent callers should treat that as success and exit 0), and
// ErrTopLevelTenantExists when it refuses a second top-level tenant.
func (c *APIClient) CreateTenantViaAPI(ctx context.Context, req *APITenantCreateRequest) (*APITenantResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "POST", "/api/v1/tenants", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusConflict {
		var conflict struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if json.NewDecoder(resp.Body).Decode(&conflict) == nil && conflict.Error.Code == "TOP_LEVEL_TENANT_EXISTS" {
			return nil, ErrTopLevelTenantExists
		}
		return nil, ErrTenantAlreadyExists
	}
	if resp.StatusCode != http.StatusCreated {
		return nil, c.parseError(resp)
	}

	// Unwrap APIResponse envelope: {"data": {...}, "timestamp": "..."}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	var tenant APITenantResponse
	if err := json.Unmarshal(envelope.Data, &tenant); err != nil {
		return nil, fmt.Errorf("failed to decode tenant data: %w", err)
	}
	return &tenant, nil
}

// GetTenantViaAPI retrieves a tenant by ID via the controller REST API.
func (c *APIClient) GetTenantViaAPI(ctx context.Context, tenantID string) (*APITenantResponse, error) {
	tenant, _, err := c.GetTenantRawViaAPI(ctx, tenantID)
	return tenant, err
}

// GetTenantRawViaAPI retrieves a tenant by ID and also returns the response's
// data payload exactly as the server sent it, for --json output.
func (c *APIClient) GetTenantRawViaAPI(ctx context.Context, tenantID string) (*APITenantResponse, json.RawMessage, error) {
	resp, err := c.doRequest(ctx, "GET", "/api/v1/tenants/"+url.PathEscape(tenantID), nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil, fmt.Errorf("tenant not found: %s%s", tenantID, serverMessageSuffix(resp))
	}
	if resp.StatusCode != http.StatusOK {
		return nil, nil, c.parseError(resp)
	}

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, nil, fmt.Errorf("failed to decode response: %w", err)
	}
	var tenant APITenantResponse
	if err := json.Unmarshal(envelope.Data, &tenant); err != nil {
		return nil, nil, fmt.Errorf("failed to decode tenant data: %w", err)
	}
	return &tenant, envelope.Data, nil
}

// ApproveTenantDeletionViaAPI calls POST /api/v1/tenants/{id}/delete/approve, the
// dual-control terminal step of tenant deletion. The route carries the tenant:approve-delete
// presence requirement, so doRequest runs the CLI presence relay (stepup.go) on the
// step-up challenge and retries with the collected token. It returns the response's
// data payload exactly as the server sent it.
func (c *APIClient) ApproveTenantDeletionViaAPI(ctx context.Context, tenantID string) (json.RawMessage, error) {
	resp, err := c.doRequest(ctx, "POST", "/api/v1/tenants/"+url.PathEscape(tenantID)+"/delete/approve", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return nil, c.parseError(resp)
	}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return envelope.Data, nil
}

// ListTenantsViaAPI lists the tenants visible to the caller via GET /api/v1/tenants.
// It returns the decoded tenants and the response's data payload exactly as the
// server sent it, for --json output.
func (c *APIClient) ListTenantsViaAPI(ctx context.Context) ([]APITenantResponse, json.RawMessage, error) {
	resp, err := c.doRequest(ctx, "GET", "/api/v1/tenants", nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, nil, c.parseError(resp)
	}

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, nil, fmt.Errorf("failed to decode response: %w", err)
	}
	var tenants []APITenantResponse
	if err := json.Unmarshal(envelope.Data, &tenants); err != nil {
		return nil, nil, fmt.Errorf("failed to decode tenant list: %w", err)
	}
	return tenants, envelope.Data, nil
}

// APITenantCrossing is a tenant-crossing record (grant or break-glass) as the
// controller serialises it (snake_case keys).
type APITenantCrossing struct {
	ID             string  `json:"id"`
	TenantID       string  `json:"tenant_id"`
	PrincipalID    string  `json:"principal_id"`
	Kind           string  `json:"kind"`
	GrantedBy      string  `json:"granted_by"`
	Justification  string  `json:"justification,omitempty"`
	ReasonCategory string  `json:"reason_category"`
	ApprovalState  string  `json:"approval_state"`
	Status         string  `json:"status"`
	CreatedAt      string  `json:"created_at"`
	ExpiresAt      string  `json:"expires_at"`
	RevokedAt      *string `json:"revoked_at"`
}

// APICrossingGrantRequest is the body of POST /api/v1/tenants/{id}/access-grants.
// A grant names no person, so the body carries the duration only.
type APICrossingGrantRequest struct {
	DurationMinutes int `json:"duration_minutes"`
}

// APIBreakGlassRequest is the body of POST /api/v1/tenants/{id}/break-glass.
type APIBreakGlassRequest struct {
	ReasonCategory string `json:"reason_category"`
	Justification  string `json:"justification"`
}

// crossingChallengeBody is the challenge part of a crossing response body.
type crossingChallengeBody struct {
	RequiredAssurance  string `json:"required_assurance"`
	BreakGlassEndpoint string `json:"break_glass_endpoint"`
}

// parseCrossingBody extracts the server's message and code (error is either a
// string or a {code, message} object) and the crossing challenge fields.
func parseCrossingBody(body []byte) (msg, code string, challenge crossingChallengeBody) {
	var env struct {
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &env) == nil && len(env.Error) > 0 {
		var obj struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		if json.Unmarshal(env.Error, &obj) == nil {
			msg, code = obj.Message, obj.Code
		} else {
			_ = json.Unmarshal(env.Error, &msg)
		}
	}
	_ = json.Unmarshal(body, &challenge)
	return msg, code, challenge
}

// crossingError turns a non-success tenant-crossing response into an error that
// carries the server's message and code. A crossing challenge (401 or 403 body
// with required_assurance "tenant-crossing", a tenant-crossing WWW-Authenticate
// header or a break_glass_endpoint) names the crossing remedy: a grant or
// `cfg tenant break-glass`.
func crossingError(resp *http.Response, action string) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))

	msg, code, challenge := parseCrossingBody(body)
	msg, code = escapeControl(msg), escapeControl(code)

	if isCrossingChallenge(resp, challenge.RequiredAssurance, challenge.BreakGlassEndpoint) {
		if msg == "" {
			msg = "access to this tenant requires an active crossing"
		}
		return fmt.Errorf("%s: %s; %s", action, msg, crossingRemedy(challenge.BreakGlassEndpoint))
	}
	if msg == "" {
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			msg = "session expired or step-up verification not completed; log in again"
		case http.StatusForbidden:
			msg = "forbidden"
		case http.StatusNotFound:
			msg = "not found"
		default:
			msg = fmt.Sprintf("unexpected status %d", resp.StatusCode)
		}
	}
	if code != "" {
		return fmt.Errorf("%s: %s (%s)", action, msg, code)
	}
	return fmt.Errorf("%s: %s", action, msg)
}

// decodeCrossingData decodes a {"data": ...} envelope into out and returns the
// data payload as received.
func decodeCrossingData(resp *http.Response, out interface{}) (json.RawMessage, error) {
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		return nil, fmt.Errorf("failed to decode response data: %w", err)
	}
	return envelope.Data, nil
}

// BreakGlassTenant invokes POST /api/v1/tenants/{id}/break-glass with the reason
// category and justification in a JSON body.
func (c *APIClient) BreakGlassTenant(ctx context.Context, tenantID string, req *APIBreakGlassRequest) (*APITenantCrossing, json.RawMessage, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, "POST", "/api/v1/tenants/"+url.PathEscape(tenantID)+"/break-glass", bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return nil, nil, crossingError(resp, "break-glass failed")
	}
	var cr APITenantCrossing
	raw, err := decodeCrossingData(resp, &cr)
	if err != nil {
		return nil, nil, err
	}
	return &cr, raw, nil
}

// ApproveTenantBreakGlass calls POST /api/v1/tenants/{id}/break-glass/{crossing_id}/approve.
func (c *APIClient) ApproveTenantBreakGlass(ctx context.Context, tenantID, crossingID string) (*APITenantCrossing, json.RawMessage, error) {
	resp, err := c.doRequest(ctx, "POST", "/api/v1/tenants/"+url.PathEscape(tenantID)+"/break-glass/"+url.PathEscape(crossingID)+"/approve", nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, nil, crossingError(resp, "approve-break-glass failed")
	}
	var cr APITenantCrossing
	raw, err := decodeCrossingData(resp, &cr)
	if err != nil {
		return nil, nil, err
	}
	return &cr, raw, nil
}

// CreateTenantAccessGrant calls POST /api/v1/tenants/{id}/access-grants.
func (c *APIClient) CreateTenantAccessGrant(ctx context.Context, tenantID string, req *APICrossingGrantRequest) (*APITenantCrossing, json.RawMessage, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to marshal request: %w", err)
	}
	resp, err := c.doRequest(ctx, "POST", "/api/v1/tenants/"+url.PathEscape(tenantID)+"/access-grants", bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return nil, nil, crossingError(resp, "grant failed")
	}
	var cr APITenantCrossing
	raw, err := decodeCrossingData(resp, &cr)
	if err != nil {
		return nil, nil, err
	}
	return &cr, raw, nil
}

// ListTenantCrossings calls GET /api/v1/tenants/{id}/access-grants and returns
// every crossing record plus the data payload as received.
func (c *APIClient) ListTenantCrossings(ctx context.Context, tenantID string) ([]APITenantCrossing, json.RawMessage, error) {
	resp, err := c.doRequest(ctx, "GET", "/api/v1/tenants/"+url.PathEscape(tenantID)+"/access-grants", nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, crossingError(resp, "listing crossings failed")
	}
	var list []APITenantCrossing
	raw, err := decodeCrossingData(resp, &list)
	if err != nil {
		return nil, nil, err
	}
	return list, raw, nil
}

// EndTenantCrossing calls DELETE /api/v1/tenants/{id}/access-grants/{crossing_id}.
func (c *APIClient) EndTenantCrossing(ctx context.Context, tenantID, crossingID string) (*APITenantCrossing, json.RawMessage, error) {
	resp, err := c.doRequest(ctx, "DELETE", "/api/v1/tenants/"+url.PathEscape(tenantID)+"/access-grants/"+url.PathEscape(crossingID), nil)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, crossingError(resp, "end-crossing failed")
	}
	var cr APITenantCrossing
	raw, err := decodeCrossingData(resp, &cr)
	if err != nil {
		return nil, nil, err
	}
	return &cr, raw, nil
}

// serverMessageSuffix returns ": <message>" from a {"error":{"message":...}} body, or "".
func serverMessageSuffix(resp *http.Response) string {
	var body struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.NewDecoder(resp.Body).Decode(&body) == nil && body.Error.Message != "" {
		return ": " + escapeControl(body.Error.Message)
	}
	return ""
}

// APIDispatchUpgradeRequest is the request body for POST /api/v1/stewards/upgrade.
type APIDispatchUpgradeRequest struct {
	Selector string `json:"selector"`
	Version  string `json:"version"`
	Platform string `json:"platform,omitempty"`
	Arch     string `json:"arch,omitempty"`
}

// APIDispatchUpgradeResponse is the response from POST /api/v1/stewards/upgrade
// and from POST /api/v1/stewards/upgrade/{id}/rollback.
type APIDispatchUpgradeResponse struct {
	UpgradeID    string `json:"upgrade_id"`
	StewardCount int    `json:"steward_count"`
	Status       string `json:"status"`
}

// APIUpgradeStewardStatus represents per-steward upgrade status within an upgrade record.
type APIUpgradeStewardStatus struct {
	Device      string `json:"device"`
	Status      string `json:"status"`
	Version     string `json:"version,omitempty"`
	CompletedAt string `json:"completed_at,omitempty"`
}

// APIUpgradeStatusResponse is the response from GET /api/v1/stewards/upgrade/{id}
// and from GET /api/v1/stewards/upgrade?selector=<selector>.
type APIUpgradeStatusResponse struct {
	UpgradeID string                    `json:"upgrade_id"`
	Stewards  []APIUpgradeStewardStatus `json:"stewards"`
}

// APIRollbackRequest is the request body for POST /api/v1/stewards/upgrade/{id}/rollback.
// Without a version the controller uses the one the steward ran before that upgrade, or
// refuses the request when the upgrade record holds none to go back to.
type APIRollbackRequest struct {
	Version string `json:"version,omitempty"`
}

// DispatchUpgrade calls POST /api/v1/stewards/upgrade and returns the dispatch result.
func (c *APIClient) DispatchUpgrade(ctx context.Context, req *APIDispatchUpgradeRequest) (*APIDispatchUpgradeResponse, error) {
	return c.postUpgrade(ctx, "/api/v1/stewards/upgrade", req)
}

// RollbackUpgrade calls POST /api/v1/stewards/upgrade/{id}/rollback and returns the new
// upgrade record's ID and status. The route answers in the shape of a dispatch.
func (c *APIClient) RollbackUpgrade(ctx context.Context, upgradeID string, req *APIRollbackRequest) (*APIDispatchUpgradeResponse, error) {
	return c.postUpgrade(ctx, "/api/v1/stewards/upgrade/"+url.PathEscape(upgradeID)+"/rollback", req)
}

// postUpgrade sends a dispatch or rollback request and decodes its answer from the
// {"data": ...} envelope.
func (c *APIClient) postUpgrade(ctx context.Context, path string, req any) (*APIDispatchUpgradeResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "POST", path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return nil, c.parseError(resp)
	}

	// Unwrap APIResponse envelope: {"data": {...}, "timestamp": "..."}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	var result APIDispatchUpgradeResponse
	if err := json.Unmarshal(envelope.Data, &result); err != nil {
		return nil, fmt.Errorf("failed to decode upgrade data: %w", err)
	}
	return &result, nil
}

// GetUpgradeStatus calls GET /api/v1/stewards/upgrade/{id} and returns the status.
func (c *APIClient) GetUpgradeStatus(ctx context.Context, upgradeID string) (*APIUpgradeStatusResponse, error) {
	result, _, err := c.GetUpgradeStatusWithHTTPStatus(ctx, upgradeID)
	return result, err
}

// GetUpgradeStatusWithHTTPStatus calls GET /api/v1/stewards/upgrade/{id} and
// returns the parsed status, the raw HTTP status code, and any transport error.
// The caller may inspect the HTTP status code before deciding whether to retry or abort.
func (c *APIClient) GetUpgradeStatusWithHTTPStatus(ctx context.Context, upgradeID string) (*APIUpgradeStatusResponse, int, error) {
	resp, err := c.doRequest(ctx, "GET", "/api/v1/stewards/upgrade/"+url.PathEscape(upgradeID), nil)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, resp.StatusCode, fmt.Errorf("upgrade status request failed with status %d", resp.StatusCode)
	}

	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, c.parseError(resp)
	}

	// Unwrap APIResponse envelope: {"data": {...}, "timestamp": "..."}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("failed to decode response: %w", err)
	}
	var result APIUpgradeStatusResponse
	if err := json.Unmarshal(envelope.Data, &result); err != nil {
		return nil, resp.StatusCode, fmt.Errorf("failed to decode status data: %w", err)
	}
	return &result, resp.StatusCode, nil
}

// ListUpgradeStatusBySelector calls GET /api/v1/stewards/upgrade?selector=<selector>
// to retrieve the most recent upgrade status per steward matching the selector.
func (c *APIClient) ListUpgradeStatusBySelector(ctx context.Context, selector string) (*APIUpgradeStatusResponse, error) {
	path := "/api/v1/stewards/upgrade?selector=" + url.QueryEscape(selector)

	resp, err := c.doRequest(ctx, "GET", path, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	// Unwrap APIResponse envelope: {"data": {...}, "timestamp": "..."}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	var result APIUpgradeStatusResponse
	if err := json.Unmarshal(envelope.Data, &result); err != nil {
		return nil, fmt.Errorf("failed to decode status data: %w", err)
	}
	return &result, nil
}

// APILauncherRolloutRequest is the body of POST /api/v1/launcher-rollout, .../halt and
// .../rollback: exactly one of StewardID and TenantID, and the version (none for halt).
type APILauncherRolloutRequest struct {
	StewardID string `json:"steward_id,omitempty"`
	TenantID  string `json:"tenant_id,omitempty"`
	Version   string `json:"version,omitempty"`
}

// APILauncherRollout is the launcher declaration stored at one level (a steward's own
// document or a tenant's policy document), as the launcher rollout routes return it.
type APILauncherRollout struct {
	StewardID      string `json:"steward_id,omitempty"`
	TenantID       string `json:"tenant_id,omitempty"`
	Version        string `json:"version"`
	AllowDowngrade bool   `json:"allow_downgrade"`
	Declared       bool   `json:"declared"`
}

// GetLauncherRollout calls GET /api/v1/launcher-rollout for one steward or one tenant.
func (c *APIClient) GetLauncherRollout(ctx context.Context, stewardID, tenantID string) (*APILauncherRollout, error) {
	q := url.Values{}
	if stewardID != "" {
		q.Set("steward_id", stewardID)
	}
	if tenantID != "" {
		q.Set("tenant_id", tenantID)
	}
	return c.launcherRolloutCall(ctx, "GET", "/api/v1/launcher-rollout?"+q.Encode(), nil)
}

// StartLauncherRollout calls POST /api/v1/launcher-rollout. A person confirms it with a
// passkey tap (the step-up handler answers the controller's presence challenge).
func (c *APIClient) StartLauncherRollout(ctx context.Context, req *APILauncherRolloutRequest) (*APILauncherRollout, error) {
	return c.launcherRolloutPost(ctx, "/api/v1/launcher-rollout", req)
}

// HaltLauncherRollout calls POST /api/v1/launcher-rollout/halt.
func (c *APIClient) HaltLauncherRollout(ctx context.Context, req *APILauncherRolloutRequest) (*APILauncherRollout, error) {
	return c.launcherRolloutPost(ctx, "/api/v1/launcher-rollout/halt", req)
}

// RollbackLauncher calls POST /api/v1/launcher-rollout/rollback.
func (c *APIClient) RollbackLauncher(ctx context.Context, req *APILauncherRolloutRequest) (*APILauncherRollout, error) {
	return c.launcherRolloutPost(ctx, "/api/v1/launcher-rollout/rollback", req)
}

func (c *APIClient) launcherRolloutPost(ctx context.Context, path string, req *APILauncherRolloutRequest) (*APILauncherRollout, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}
	return c.launcherRolloutCall(ctx, "POST", path, bytes.NewReader(body))
}

// launcherRolloutCall sends one launcher rollout request and decodes the declaration
// from the {"data": ...} envelope.
func (c *APIClient) launcherRolloutCall(ctx context.Context, method, path string, body io.Reader) (*APILauncherRollout, error) {
	resp, err := c.doRequest(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}
	var result APILauncherRollout
	if _, err := decodeCrossingData(resp, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// ListPendingRefreshes lists pending registration-refresh requests.
// An empty tenantID returns entries for all tenants.
func (c *APIClient) ListPendingRefreshes(ctx context.Context, tenantID string) ([]APIPendingRefreshEntry, error) {
	path := "/api/v1/stewards/refresh/pending"
	if tenantID != "" {
		path += "?tenant_id=" + url.QueryEscape(tenantID)
	}

	resp, err := c.doRequest(ctx, "GET", path, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var entries []APIPendingRefreshEntry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return entries, nil
}

// ApproveRefresh approves a pending registration-refresh request by pending_id.
func (c *APIClient) ApproveRefresh(ctx context.Context, pendingID string) (*APIApproveRefreshResponse, error) {
	resp, err := c.doRequest(ctx, "POST", "/api/v1/stewards/refresh/"+url.PathEscape(pendingID)+"/approve", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var result APIApproveRefreshResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return &result, nil
}

// RejectRefresh rejects a pending registration-refresh request by pending_id.
func (c *APIClient) RejectRefresh(ctx context.Context, pendingID, reason string) error {
	body, err := json.Marshal(struct {
		Reason string `json:"reason,omitempty"`
	}{Reason: reason})
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "POST", "/api/v1/stewards/refresh/"+url.PathEscape(pendingID)+"/reject", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return c.parseError(resp)
	}
	return nil
}

// GetRefreshPolicy retrieves the per-tenant registration-refresh policy.
func (c *APIClient) GetRefreshPolicy(ctx context.Context, tenantID string) (*APIRefreshPolicyResponse, error) {
	resp, err := c.doRequest(ctx, "GET", "/api/v1/tenants/"+url.PathEscape(tenantID)+"/refresh-policy", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var policy APIRefreshPolicyResponse
	if err := json.NewDecoder(resp.Body).Decode(&policy); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return &policy, nil
}

// SetRefreshPolicy creates or replaces the per-tenant registration-refresh policy.
func (c *APIClient) SetRefreshPolicy(ctx context.Context, tenantID, mode string, maxDormancyDays *int) error {
	reqBody := struct {
		Mode            string `json:"mode"`
		MaxDormancyDays *int   `json:"max_dormancy_days,omitempty"`
	}{
		Mode:            mode,
		MaxDormancyDays: maxDormancyDays,
	}
	body, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "PUT", "/api/v1/tenants/"+url.PathEscape(tenantID)+"/refresh-policy", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return c.parseError(resp)
	}
	return nil
}

// APIResolveSelectorRequest is the request body for POST /api/v1/fleet/resolve.
type APIResolveSelectorRequest struct {
	Selector string `json:"selector"`
}

// ResolveSelector calls POST /api/v1/fleet/resolve and returns the matched stewards.
// The response is unwrapped from the standard {"data": [...]} envelope.
func (c *APIClient) ResolveSelector(ctx context.Context, selector string) ([]StewardInfo, error) {
	body, err := json.Marshal(APIResolveSelectorRequest{Selector: selector})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "POST", "/api/v1/fleet/resolve", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, &apiStatusError{Status: resp.StatusCode, Err: c.parseError(resp)}
	}

	var envelope struct {
		Data []StewardInfo `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return envelope.Data, nil
}

// apiStatusError is an API error that also carries the HTTP status of the refusal, so a
// caller can tell a refused permission (403) from any other failure. Its text is Err's.
type apiStatusError struct {
	Status int
	Err    error
}

func (e *apiStatusError) Error() string { return e.Err.Error() }
func (e *apiStatusError) Unwrap() error { return e.Err }

// parseError extracts error message from HTTP response
func (c *APIClient) parseError(resp *http.Response) error {
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("API error (status %d)", resp.StatusCode)
	}
	return withProofRefusal(resp, body, apiErrorText(resp, body))
}

// apiErrorText is the generic error of an API error response whose body is already read.
func apiErrorText(resp *http.Response, body []byte) error {
	// The flat shapes {"error":"..."} and {"message":"..."}. The controller's nested
	// envelope fails this decode (its "error" is an object) and is read below.
	var errResp struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &errResp); err == nil {
		if errResp.Error != "" {
			return fmt.Errorf("API error: %s", escapeControl(errResp.Error))
		}
		if errResp.Message != "" {
			return fmt.Errorf("API error: %s", escapeControl(errResp.Message))
		}
	}

	if text := envelopeErrorText(body); text != "" {
		return fmt.Errorf("API error (status %d): %s", resp.StatusCode, text)
	}

	// Not JSON, or an envelope with no message: the raw body. Trailing whitespace is
	// cut so the newline that ends an encoded body does not show as an escaped \x0a.
	return fmt.Errorf("API error (status %d): %s", resp.StatusCode, escapeControl(strings.TrimRight(string(body), " \t\r\n")))
}

// envelopeErrorText is "<message> (<code>)" of the controller's error envelope
// {"error":{"code":"...","message":"..."},"timestamp":"..."}, each part escaped, with
// " (<code>)" left out when the code is empty. It is "" when the body is not that
// envelope or its message is empty. The code stays in the text on purpose:
// explainTPMRefusal matches TPM_ATTESTATION_REQUIRED in the error string.
func envelopeErrorText(body []byte) string {
	var envelope struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &envelope) != nil || envelope.Error.Message == "" {
		return ""
	}
	text := escapeControl(envelope.Error.Message)
	if envelope.Error.Code != "" {
		text += " (" + escapeControl(envelope.Error.Code) + ")"
	}
	return text
}

// holdsBearerSession reports whether the client was built with the token of a stored
// cfg session (SessionToken), as opposed to a one-time credential in BearerToken.
func (c *APIClient) holdsBearerSession() bool { return c.sessionToken != "" }

// setDeviceKey replaces the key the client's proofs are made with: the web-session
// agent swaps it when the client adopts another stored session.
func (c *APIClient) setDeviceKey(k *deviceKey) { c.deviceKey.Store(k) }

// currentDeviceKey returns the key the next proof is made with, or nil.
func (c *APIClient) currentDeviceKey() *deviceKey { return c.deviceKey.Load() }

// sessionIssueRequest is the JSON body for POST /api/v1/sessions.
type sessionIssueRequest struct {
	ConnectionName string `json:"connection_name"`
}

// sessionIssueResponse is the JSON response from POST /api/v1/sessions (HTTP 201).
type sessionIssueResponse struct {
	SessionID      string    `json:"session_id"`
	Token          string    `json:"token"`
	IssuedAt       time.Time `json:"issued_at"`
	IdleTTLSeconds int64     `json:"idle_ttl_seconds"`
	AbsoluteExpiry time.Time `json:"absolute_expiry"`
}

// IssueSession calls POST /api/v1/sessions and returns the session response.
// The caller must be using an admin mTLS credential (client cert).
func (c *APIClient) IssueSession(ctx context.Context, connectionName string) (*sessionIssueResponse, error) {
	body, err := json.Marshal(sessionIssueRequest{ConnectionName: connectionName})
	if err != nil {
		return nil, fmt.Errorf("session create: marshal: %w", err)
	}
	resp, err := c.doRequestWithContentType(ctx, "POST", "/api/v1/sessions", bytes.NewReader(body), "application/json")
	if err != nil {
		return nil, fmt.Errorf("session create: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		return nil, c.parseError(resp)
	}
	var out sessionIssueResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("session create: decode response: %w", err)
	}
	return &out, nil
}

// RevokeSession calls DELETE /api/v1/sessions/{id}.
// A 404 is treated as success (already gone).
func (c *APIClient) RevokeSession(ctx context.Context, sessionID string) error {
	resp, err := c.doRequestWithContentType(ctx, "DELETE", "/api/v1/sessions/"+url.PathEscape(sessionID), nil, "")
	if err != nil {
		return fmt.Errorf("session revoke: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil // already revoked or never existed
	}
	if resp.StatusCode != http.StatusOK {
		return c.parseError(resp)
	}
	return nil
}

// --- WebAuthn credential management (Issue #2783) ---

// APIWebAuthnCredentialInfo is the CLI-side view of a registered WebAuthn credential.
type APIWebAuthnCredentialInfo struct {
	ID           string   `json:"id"`
	Label        string   `json:"label,omitempty"`
	Transport    []string `json:"transport,omitempty"`
	RegisteredAt string   `json:"registered_at"`
}

// APIWebAuthnListResponse is the response from GET /api/v1/accounts/{username}/webauthn/credentials.
type APIWebAuthnListResponse struct {
	Username    string                      `json:"username"`
	Credentials []APIWebAuthnCredentialInfo `json:"credentials"`
}

// APIWebAuthnRegisterFinishResponse is the response from POST .../webauthn/register/finish.
type APIWebAuthnRegisterFinishResponse struct {
	CredentialID []byte `json:"credential_id"`
	Label        string `json:"label,omitempty"`
	RegisteredAt string `json:"registered_at"`
}

// WebAuthnListCredentials calls GET /api/v1/accounts/{username}/webauthn/credentials
// and returns the list of registered credentials for that account.
func (c *APIClient) WebAuthnListCredentials(ctx context.Context, username string) (*APIWebAuthnListResponse, error) {
	resp, err := c.doRequest(ctx, "GET", "/api/v1/accounts/"+url.PathEscape(username)+"/webauthn/credentials", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	var result APIWebAuthnListResponse
	if err := json.Unmarshal(envelope.Data, &result); err != nil {
		return nil, fmt.Errorf("failed to decode credential list: %w", err)
	}
	return &result, nil
}

// WebAuthnBeginRegistration calls POST /api/v1/accounts/{username}/webauthn/register/begin
// and returns the raw PublicKeyCredentialCreationOptions JSON (the data field from the
// APIResponse envelope). The caller passes this JSON to the browser's navigator.credentials.create().
// body is the optional JSON request body (the TPM proof a software authenticator
// sends for an account that requires one); nil sends no body.
func (c *APIClient) WebAuthnBeginRegistration(ctx context.Context, username string, body []byte) (json.RawMessage, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	resp, err := c.doRequest(ctx, "POST", "/api/v1/accounts/"+url.PathEscape(username)+"/webauthn/register/begin", reader)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return envelope.Data, nil
}

// WebAuthnFinishRegistration calls POST /api/v1/accounts/{username}/webauthn/register/finish
// with the authenticator response JSON from the browser's navigator.credentials.create() result.
// label is attached as a query parameter. Returns the registered credential metadata.
func (c *APIClient) WebAuthnFinishRegistration(ctx context.Context, username, label string, credResponseJSON []byte) (*APIWebAuthnRegisterFinishResponse, error) {
	path := "/api/v1/accounts/" + url.PathEscape(username) + "/webauthn/register/finish"
	if label != "" {
		path += "?label=" + url.QueryEscape(label)
	}

	resp, err := c.doRequest(ctx, "POST", path, bytes.NewReader(credResponseJSON))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated {
		return nil, c.parseError(resp)
	}

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	var result APIWebAuthnRegisterFinishResponse
	if err := json.Unmarshal(envelope.Data, &result); err != nil {
		return nil, fmt.Errorf("failed to decode finish response: %w", err)
	}
	return &result, nil
}

// PresenceActionBinding names the one guarded request a presence ceremony authorizes:
// the body of POST /api/v1/webauthn/presence/begin for a direct (non-relay) ceremony.
// The controller binds the minted token to exactly these values and refuses it for any
// other method, path, body or permission. Field names are the controller's wire names.
type PresenceActionBinding struct {
	Method       string `json:"method"`
	Path         string `json:"path"`
	BodyHash     string `json:"body_hash"`
	PermissionID string `json:"permission_id"`
}

// WebAuthnPresenceBegin calls POST /api/v1/webauthn/presence/begin with no body to start
// a presence assertion ceremony for the CLI presence relay, whose binding is carried by
// the lodged request instead. Returns the raw PublicKeyCredentialRequestOptions JSON
// (the data field from the APIResponse envelope). The caller passes this JSON to the
// browser's navigator.credentials.get() to produce an authenticator assertion.
func (c *APIClient) WebAuthnPresenceBegin(ctx context.Context) (json.RawMessage, error) {
	return c.webAuthnPresenceBegin(ctx, nil)
}

// WebAuthnPresenceBeginForAction starts a presence ceremony bound to binding, the exact
// guarded request the resulting token will be attached to (method, path, body hash and
// permission id). The controller refuses a begin whose binding is incomplete.
func (c *APIClient) WebAuthnPresenceBeginForAction(ctx context.Context, binding PresenceActionBinding) (json.RawMessage, error) {
	body, err := json.Marshal(binding)
	if err != nil {
		return nil, fmt.Errorf("failed to encode presence binding: %w", err)
	}
	return c.webAuthnPresenceBegin(ctx, bytes.NewReader(body))
}

func (c *APIClient) webAuthnPresenceBegin(ctx context.Context, body io.Reader) (json.RawMessage, error) {
	resp, err := c.doRequest(ctx, "POST", "/api/v1/webauthn/presence/begin", body)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode presence begin response: %w", err)
	}
	return envelope.Data, nil
}

// WebAuthnPresenceFinish calls POST /api/v1/webauthn/presence/finish with the
// authenticator assertion response JSON from the browser's navigator.credentials.get()
// result. Returns the single-use presence token to attach as X-Presence-Token on the
// guarded action request. The token is valid for presenceTokenTTL (30 s) server-side.
func (c *APIClient) WebAuthnPresenceFinish(ctx context.Context, assertionResponseJSON []byte) (string, error) {
	resp, err := c.doRequest(ctx, "POST", "/api/v1/webauthn/presence/finish", bytes.NewReader(assertionResponseJSON))
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", c.parseError(resp)
	}

	// The controller wraps the result in the APIResponse envelope (data field).
	var envelope struct {
		Data struct {
			PresenceToken string `json:"presence_token"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return "", fmt.Errorf("failed to decode presence finish response: %w", err)
	}
	if envelope.Data.PresenceToken == "" {
		return "", fmt.Errorf("server returned empty presence token")
	}
	return envelope.Data.PresenceToken, nil
}

// --- Enrolment tokens and headless credential enrolment (Issue #3720) ---

// MintEnrolmentTokenResponse mirrors api.EnrolmentTokenResponse on the controller.
// Token carries the raw secret only in the mint response; every other path
// (including revoke) leaves it empty.
type MintEnrolmentTokenResponse struct {
	ID          string  `json:"id"`
	Token       string  `json:"token,omitempty"`
	TokenPrefix string  `json:"token_prefix"`
	TenantID    string  `json:"tenant_id"`
	CreatedAt   string  `json:"created_at"`
	ExpiresAt   string  `json:"expires_at"`
	Revoked     bool    `json:"revoked"`
	RevokedAt   *string `json:"revoked_at,omitempty"`
	// CreatedBy, SpentAt and Status are populated on list rows only.
	CreatedBy string  `json:"created_by,omitempty"`
	SpentAt   *string `json:"spent_at,omitempty"`
	Status    string  `json:"status,omitempty"`
}

// MintEnrolmentToken calls POST /api/v1/enrolment-tokens. The caller must already be
// authenticated (admin mTLS bundle or a stepped-up session) — this method attaches no
// credential of its own, it only sends the request through whatever bearer/mTLS
// configuration c already carries.
func (c *APIClient) MintEnrolmentToken(ctx context.Context, tenantID string) (*MintEnrolmentTokenResponse, error) {
	body, err := json.Marshal(struct {
		TenantID string `json:"tenant_id"`
	}{TenantID: tenantID})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "POST", "/api/v1/enrolment-tokens", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated {
		return nil, c.parseError(resp)
	}

	var envelope struct {
		Data MintEnrolmentTokenResponse `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return &envelope.Data, nil
}

// ListEnrolmentTokens calls GET /api/v1/enrolment-tokens. Rows never carry the raw
// token — only the non-secret token_prefix.
func (c *APIClient) ListEnrolmentTokens(ctx context.Context) ([]MintEnrolmentTokenResponse, error) {
	resp, err := c.doRequest(ctx, "GET", "/api/v1/enrolment-tokens", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var envelope struct {
		Data []MintEnrolmentTokenResponse `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return envelope.Data, nil
}

// RevokeEnrolmentToken calls POST /api/v1/enrolment-tokens/{id}/revoke. The response
// never carries the raw token value — revocation does not re-disclose a secret that
// was already shown once at mint time.
func (c *APIClient) RevokeEnrolmentToken(ctx context.Context, id string) (*MintEnrolmentTokenResponse, error) {
	resp, err := c.doRequest(ctx, "POST", "/api/v1/enrolment-tokens/"+url.PathEscape(id)+"/revoke", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, c.parseError(resp)
	}

	var envelope struct {
		Data MintEnrolmentTokenResponse `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return &envelope.Data, nil
}

// LodgeCredentialRequestBody mirrors api.LodgeCredentialRequestBody on the controller.
// CSRPEM is the only field that carries key material, and it carries only the public
// key: it is a PEM CERTIFICATE REQUEST self-signed by a private key that never appears
// in this struct, or anywhere else in a lodge request (Issue #3720 [REQUIRED TEST]).
// Hostname, Label, Platform and Purpose are display-only text.
type LodgeCredentialRequestBody struct {
	CSRPEM   string `json:"csr_pem"`
	Hostname string `json:"hostname,omitempty"`
	Label    string `json:"label,omitempty"`
	Platform string `json:"platform,omitempty"`
	Purpose  string `json:"purpose,omitempty"`
}

// LodgeCredentialRequestResponse mirrors api.LodgeCredentialRequestResponse.
// CollectSecret is returned exactly once, by this call alone — no later call ever
// re-discloses it.
type LodgeCredentialRequestResponse struct {
	RequestID                 string `json:"request_id"`
	PublicKeyFingerprint      string `json:"public_key_fingerprint"`
	PublicKeyFingerprintShort string `json:"public_key_fingerprint_short"`
	CollectSecret             string `json:"collect_secret"`
	ExpiresAt                 string `json:"expires_at"`
}

// LodgeCredentialRequest calls POST /api/v1/credential-requests/lodge, authenticated
// by this client's bearer token — the enrolment token itself. Unlike every other
// method in this file the controller accepts no API key, mTLS certificate, or session
// on this call; the enrolment token is the only credential involved.
func (c *APIClient) LodgeCredentialRequest(ctx context.Context, body LodgeCredentialRequestBody) (*LodgeCredentialRequestResponse, error) {
	reqBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "POST", "/api/v1/credential-requests/lodge", bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated {
		return nil, c.parseError(resp)
	}

	var envelope struct {
		Data LodgeCredentialRequestResponse `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return &envelope.Data, nil
}

// CollectCredentialRequestResponse mirrors api.CollectCredentialRequestResponse —
// the signed certificate, returned exactly once on a successful collection.
type CollectCredentialRequestResponse struct {
	CertificatePEM   string   `json:"certificate_pem"`
	CACertificatePEM string   `json:"ca_certificate_pem"`
	SerialNumber     string   `json:"serial_number"`
	AccountID        string   `json:"account_id"`
	GrantedMarkers   []string `json:"granted_markers"`
	ExpiresAt        string   `json:"expires_at"`
}

// CollectCredentialRequestResult is the outcome of one poll against the collect
// endpoint. Exactly one of Certificate, AlreadyGone, or a non-empty Status is
// meaningful: Status is one of "pending", "denied", "expired" (echoed from the
// controller), or the client-synthesized "retry" for a 503 (the controller is not the
// authoritative node for minting right now; the request itself is untouched).
type CollectCredentialRequestResult struct {
	Status      string
	Certificate *CollectCredentialRequestResponse
	AlreadyGone bool
}

// CollectCredentialRequest calls POST /api/v1/credential-requests/{id}/collect,
// authenticated by this client's bearer token — the collect secret returned once by
// LodgeCredentialRequest. It performs exactly one poll; the caller decides whether and
// how often to call it again. An unknown request ID and a wrong collect secret are
// indistinguishable on the wire (both 404) and are surfaced here as an error, since
// that condition can never resolve itself by polling again.
func (c *APIClient) CollectCredentialRequest(ctx context.Context, requestID string) (*CollectCredentialRequestResult, error) {
	resp, err := c.doRequest(ctx, "POST", "/api/v1/credential-requests/"+url.PathEscape(requestID)+"/collect", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusGone:
		return &CollectCredentialRequestResult{AlreadyGone: true}, nil
	case http.StatusServiceUnavailable:
		return &CollectCredentialRequestResult{Status: "retry"}, nil
	case http.StatusOK:
		var envelope struct {
			Data struct {
				Status           string   `json:"status,omitempty"`
				CertificatePEM   string   `json:"certificate_pem,omitempty"`
				CACertificatePEM string   `json:"ca_certificate_pem,omitempty"`
				SerialNumber     string   `json:"serial_number,omitempty"`
				AccountID        string   `json:"account_id,omitempty"`
				GrantedMarkers   []string `json:"granted_markers,omitempty"`
				ExpiresAt        string   `json:"expires_at,omitempty"`
			} `json:"data"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
			return nil, fmt.Errorf("failed to decode response: %w", err)
		}
		if envelope.Data.Status != "" {
			return &CollectCredentialRequestResult{Status: envelope.Data.Status}, nil
		}
		return &CollectCredentialRequestResult{Certificate: &CollectCredentialRequestResponse{
			CertificatePEM:   envelope.Data.CertificatePEM,
			CACertificatePEM: envelope.Data.CACertificatePEM,
			SerialNumber:     envelope.Data.SerialNumber,
			AccountID:        envelope.Data.AccountID,
			GrantedMarkers:   envelope.Data.GrantedMarkers,
			ExpiresAt:        envelope.Data.ExpiresAt,
		}}, nil
	default:
		return nil, c.parseError(resp)
	}
}

// --- browser-authenticated CLI login (Issue #3721) ---

// LodgeCliLoginRequestBody is the POST /api/v1/cli-login/lodge body. VerifierHash is the
// SHA-256 hex digest of a verifier generated and retained locally — the raw value is
// never sent here.
type LodgeCliLoginRequestBody struct {
	VerifierHash string `json:"verifier_hash"`
}

// LodgeCliLoginResponse mirrors api.LodgeCliLoginResponse.
type LodgeCliLoginResponse struct {
	RequestID string `json:"request_id"`
	UserCode  string `json:"user_code"`
	ExpiresAt string `json:"expires_at"`
}

// LodgeCliLogin calls POST /api/v1/cli-login/lodge. Unauthenticated — this is the
// bootstrap path for an operator holding no prior credential.
func (c *APIClient) LodgeCliLogin(ctx context.Context, verifierHash string) (*LodgeCliLoginResponse, error) {
	reqBody, err := json.Marshal(LodgeCliLoginRequestBody{VerifierHash: verifierHash})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "POST", "/api/v1/cli-login/lodge", bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated {
		return nil, c.parseError(resp)
	}

	var envelope struct {
		Data LodgeCliLoginResponse `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return &envelope.Data, nil
}

// CollectCliLoginResult is the outcome of one poll against the cli-login collect
// endpoint. Exactly one of Token (on success), AlreadyGone, or a non-empty Status is
// meaningful: Status is one of "pending", "denied", "expired" (echoed from the
// controller).
type CollectCliLoginResult struct {
	Status         string
	Token          string
	SessionID      string
	AbsoluteExpiry time.Time
	AlreadyGone    bool
}

// CollectCliLogin calls POST /api/v1/cli-login/{id}/collect, authenticated by this
// client's bearer token — the verifier generated at lodge time. It performs exactly one
// poll; the caller decides whether and how often to call it again. An unknown request ID
// and a wrong verifier are indistinguishable on the wire (both 404) and are surfaced here
// as an error, since that condition can never resolve itself by polling again.
func (c *APIClient) CollectCliLogin(ctx context.Context, requestID string) (*CollectCliLoginResult, error) {
	resp, err := c.doRequest(ctx, "POST", "/api/v1/cli-login/"+url.PathEscape(requestID)+"/collect", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusGone:
		return &CollectCliLoginResult{AlreadyGone: true}, nil
	case http.StatusOK:
		var envelope struct {
			Data struct {
				Status         string    `json:"status"`
				Token          string    `json:"token,omitempty"`
				SessionID      string    `json:"session_id,omitempty"`
				AbsoluteExpiry time.Time `json:"absolute_expiry,omitempty"`
			} `json:"data"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
			return nil, fmt.Errorf("failed to decode response: %w", err)
		}
		return &CollectCliLoginResult{
			Status:         envelope.Data.Status,
			Token:          envelope.Data.Token,
			SessionID:      envelope.Data.SessionID,
			AbsoluteExpiry: envelope.Data.AbsoluteExpiry,
		}, nil
	default:
		return nil, c.parseError(resp)
	}
}

// --- CLI presence relay (Issue #4287) ---

// LodgeCliPresenceRequestBody mirrors api.LodgeCliPresenceRequestBody on the
// controller. BodyHash is the SHA-256 hex digest of the guarded request's body (an
// empty body hashes to a fixed, well-known value).
//
// These four bound values are the whole body: the relay's confirmation page renders the
// action from them and from nothing else, so there is no display-text field for a
// caller to describe one action while binding another (handlers_cli_presence.go).
type LodgeCliPresenceRequestBody struct {
	Method     string `json:"method"`
	Path       string `json:"path"`
	BodyHash   string `json:"body_sha256"`
	Permission string `json:"permission"`
}

// LodgeCliPresenceResponse mirrors api.LodgeCliPresenceResponse.
type LodgeCliPresenceResponse struct {
	RequestID string `json:"request_id"`
	UserCode  string `json:"user_code"`
	ExpiresAt string `json:"expires_at"`
}

// LodgeCliPresence calls POST /api/v1/cli-presence/lodge, authenticated by this
// client's existing bearer/mTLS credential — the same credential that received the
// presence step-up challenge in the first place.
func (c *APIClient) LodgeCliPresence(ctx context.Context, body LodgeCliPresenceRequestBody) (*LodgeCliPresenceResponse, error) {
	reqBody, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal request: %w", err)
	}

	resp, err := c.doRequest(ctx, "POST", "/api/v1/cli-presence/lodge", bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusCreated {
		return nil, c.parseError(resp)
	}

	var envelope struct {
		Data LodgeCliPresenceResponse `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return &envelope.Data, nil
}

// CollectCliPresenceResult is the outcome of one poll against the cli-presence collect
// endpoint. Exactly one of PresenceToken (on success), AlreadyGone, or a non-empty
// Status is meaningful.
type CollectCliPresenceResult struct {
	Status        string
	PresenceToken string
	AlreadyGone   bool
}

// CollectCliPresence calls POST /api/v1/cli-presence/{id}/collect, authenticated by
// this client's existing bearer/mTLS credential — the same one that lodged the
// request. A collect by any other credential is rejected server-side
// (REQUEST_ACCOUNT_MISMATCH). Performs exactly one poll; the caller decides whether
// and how often to call it again.
func (c *APIClient) CollectCliPresence(ctx context.Context, requestID string) (*CollectCliPresenceResult, error) {
	resp, err := c.doRequest(ctx, "POST", "/api/v1/cli-presence/"+url.PathEscape(requestID)+"/collect", nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	switch resp.StatusCode {
	case http.StatusGone:
		return &CollectCliPresenceResult{AlreadyGone: true}, nil
	case http.StatusOK:
		var envelope struct {
			Data struct {
				Status        string `json:"status"`
				PresenceToken string `json:"presence_token,omitempty"`
			} `json:"data"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
			return nil, fmt.Errorf("failed to decode response: %w", err)
		}
		return &CollectCliPresenceResult{
			Status:        envelope.Data.Status,
			PresenceToken: envelope.Data.PresenceToken,
		}, nil
	default:
		return nil, c.parseError(resp)
	}
}

// apiErrorCode extracts the structured error code from a JSON error response body
// shaped {"error":{"code":"...","message":"..."}}, consuming resp.Body. Returns "" when
// the body does not carry that shape.
func apiErrorCode(resp *http.Response) string {
	return apiErrorCodeFrom(resp.Body)
}

// apiErrorCodeFrom returns the code of the API error envelope read from body, or ""
// when body is not such an envelope (including one cut short by a size limit).
func apiErrorCodeFrom(body io.Reader) string {
	var envelope struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.NewDecoder(body).Decode(&envelope); err != nil {
		return ""
	}
	return envelope.Error.Code
}

// WebAuthnRevokeCredential calls POST /api/v1/accounts/{username}/webauthn/revoke/{credential_id}
// to remove the specified credential from the account. credential_id must be the base64url-encoded
// credential ID (as returned by WebAuthnListCredentials).
func (c *APIClient) WebAuthnRevokeCredential(ctx context.Context, username, credentialID string) error {
	path := "/api/v1/accounts/" + url.PathEscape(username) + "/webauthn/revoke/" + url.PathEscape(credentialID)
	resp, err := c.doRequest(ctx, "POST", path, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusNoContent {
		return c.parseError(resp)
	}
	return nil
}

// FleetKindColumn is one column of a fact kind.
type FleetKindColumn struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Order is "number" or "version", and empty for a column of text.
	Order string `json:"order,omitempty"`
}

// FleetKind is one kind of fact that can be asked for.
type FleetKind struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	Source      string            `json:"source"`
	Columns     []FleetKindColumn `json:"columns"`
	// Platforms names the platforms of a live kind.
	Platforms []string `json:"platforms,omitempty"`
}

// FleetKinds is the answer of GET /api/v1/query/kinds.
type FleetKinds struct {
	Kinds     []FleetKind `json:"kinds"`
	Operators []string    `json:"operators"`
	// Raw says whether raw queries are allowed, over RawTables.
	Raw       bool            `json:"raw"`
	RawTables []FleetRawTable `json:"raw_tables"`
}

// FleetFilter is one filter of a question.
type FleetFilter struct {
	Column string `json:"column"`
	Op     string `json:"op"`
	Value  string `json:"value"`
}

// FleetTarget names the devices of a question: Selector or Devices.
type FleetTarget struct {
	Selector string   `json:"selector,omitempty"`
	Devices  []string `json:"devices,omitempty"`
}

// FleetQueryRequest is the body of POST /api/v1/query.
type FleetQueryRequest struct {
	Kind    string        `json:"kind"`
	Filters []FleetFilter `json:"filters,omitempty"`
	FleetTarget
}

// FleetRawQueryRequest is the body of POST /api/v1/query/raw.
type FleetRawQueryRequest struct {
	SQL string `json:"sql"`
	FleetTarget
}

// FleetRawTable is a table that a raw query may name.
type FleetRawTable struct {
	Name      string   `json:"name"`
	Platforms []string `json:"platforms"`
	Columns   []string `json:"columns"`
}

// FleetDevice is the entry of one device in an answer.
type FleetDevice struct {
	DeviceID   string              `json:"device_id"`
	Hostname   string              `json:"hostname"`
	Outcome    string              `json:"outcome"`
	Source     string              `json:"source"`
	ObservedAt *time.Time          `json:"observed_at,omitempty"`
	LastSeen   *time.Time          `json:"last_seen,omitempty"`
	Reason     string              `json:"reason,omitempty"`
	Rows       []map[string]string `json:"rows,omitempty"`
	// NotCompared counts the rows that greater or less could not compare. They are not in Rows.
	NotCompared int `json:"not_compared,omitempty"`
}

// FleetSummary counts the devices of an answer.
type FleetSummary struct {
	Devices      int `json:"devices"`
	WithRows     int `json:"with_rows"`
	Answered     int `json:"answered"`
	Partial      int `json:"partial"`
	NotReached   int `json:"not_reached"`
	NotAvailable int `json:"not_available"`
	NoData       int `json:"no_data"`
	Failed       int `json:"failed"`
	Refused      int `json:"refused"`
	UnknownIDs   int `json:"unknown_ids"`
	NotCompared  int `json:"not_compared"`
}

// FleetAnswer is the answer to a question about the fleet.
type FleetAnswer struct {
	Kind    string        `json:"kind"`
	Source  string        `json:"source"`
	Columns []string      `json:"columns"`
	AskedAt time.Time     `json:"asked_at"`
	Summary FleetSummary  `json:"summary"`
	Devices []FleetDevice `json:"devices"`
	// Notes say what the rows of the answer do not hold.
	Notes []string `json:"notes,omitempty"`
}

// FleetQueryKinds calls GET /api/v1/query/kinds. It also returns the data as the
// controller sent it.
func (c *APIClient) FleetQueryKinds(ctx context.Context) (*FleetKinds, json.RawMessage, error) {
	var kinds FleetKinds
	raw, err := c.fleetQueryCall(ctx, http.MethodGet, "/api/v1/query/kinds", nil, &kinds)
	return &kinds, raw, err
}

// FleetQuery calls POST /api/v1/query. The route is Strong + presence gated; the step-up
// relay on the client answers the challenge. It also returns the data as the controller
// sent it.
func (c *APIClient) FleetQuery(ctx context.Context, question FleetQueryRequest) (*FleetAnswer, json.RawMessage, error) {
	return c.fleetAnswerCall(ctx, "/api/v1/query", question)
}

// FleetRawQuery calls POST /api/v1/query/raw, which is gated as FleetQuery is.
func (c *APIClient) FleetRawQuery(ctx context.Context, question FleetRawQueryRequest) (*FleetAnswer, json.RawMessage, error) {
	return c.fleetAnswerCall(ctx, "/api/v1/query/raw", question)
}

// fleetAnswerCall posts a question and decodes the answer.
func (c *APIClient) fleetAnswerCall(ctx context.Context, path string, question any) (*FleetAnswer, json.RawMessage, error) {
	body, err := json.Marshal(question)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to encode request: %w", err)
	}
	var answer FleetAnswer
	raw, err := c.fleetQueryCall(ctx, http.MethodPost, path, bytes.NewReader(body), &answer)
	return &answer, raw, err
}

// fleetQueryCall sends one request and decodes the data of the answer into out.
func (c *APIClient) fleetQueryCall(ctx context.Context, method, path string, body io.Reader, out any) (json.RawMessage, error) {
	resp, err := c.doRequest(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		err := c.parseError(resp)
		if resp.StatusCode == http.StatusTooManyRequests {
			if seconds, parseErr := strconv.Atoi(resp.Header.Get("Retry-After")); parseErr == nil && seconds > 0 {
				return nil, fmt.Errorf("%w; try again after %s", err, countOf(seconds, "second", "seconds"))
			}
		}
		return nil, err
	}

	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		return nil, fmt.Errorf("failed to decode response: %w", err)
	}
	return envelope.Data, nil
}
