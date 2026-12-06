// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
// Package workflow provides HTTP client capabilities for workflow engine API operations.
//
// This module implements HTTP client functionality with authentication, rate limiting,
// retry logic, and comprehensive error handling for API-based workflow steps.
//
// Key features:
//   - Multiple authentication methods (Bearer, API Key, Basic, OAuth2, Custom)
//   - Automatic retry with exponential backoff
//   - Rate limiting with burst support
//   - Timeout and cancellation support
//   - Response validation and error handling
//
// Basic usage:
//
//	client := NewHTTPClient(HTTPClientConfig{
//		Timeout: 30 * time.Second,
//		RetryConfig: &RetryConfig{
//			MaxAttempts: 3,
//			InitialDelay: time.Second,
//		},
//	})
//
//	response, err := client.ExecuteRequest(ctx, &HTTPConfig{
//		URL:    "https://api.example.com/users",
//		Method: "GET",
//		Auth: &AuthConfig{
//			Type: AuthTypeBearer,
//			BearerToken: "token",
//		},
//	})
package workflow

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/time/rate"

	"github.com/cfgis/cfgms/pkg/cert"
)

// HTTPClient provides HTTP request capabilities for workflow engine
type HTTPClient struct {
	client      *http.Client
	rateLimiter *rate.Limiter
	config      HTTPClientConfig
}

// HTTPClientConfig defines configuration for the HTTP client
type HTTPClientConfig struct {
	// Timeout for HTTP requests (default: 30 seconds)
	Timeout time.Duration

	// DefaultRetryConfig for requests without specific retry configuration
	DefaultRetryConfig *RetryConfig

	// DefaultRateLimitConfig for requests without specific rate limiting
	DefaultRateLimitConfig *RateLimitConfig

	// UserAgent for HTTP requests
	UserAgent string

	// MaxIdleConns for HTTP transport
	MaxIdleConns int

	// MaxIdleConnsPerHost for HTTP transport
	MaxIdleConnsPerHost int

	// MaxRequestBodyBytes limits the serialized request body (default: 10 MiB).
	MaxRequestBodyBytes int64

	// MaxResponseBodyBytes limits response buffering (default: 10 MiB).
	MaxResponseBodyBytes int64

	// AllowPrivateNetworks disables SSRF network filtering. It is intended only
	// for isolated tests; production workflow clients must leave it false.
	AllowPrivateNetworks bool

	// RootCAPEM replaces the system roots as the set of authorities a server
	// certificate is verified against (PEM). Certificate verification stays on; nil
	// keeps the system roots. A value that is not valid PEM makes every TLS
	// connection fail. It exists so a test can trust the certificate of a local
	// server it generated, and no production composition sets it.
	RootCAPEM []byte
}

const defaultHTTPBodyLimit int64 = 10 << 20

// HTTPResponse represents the response from an HTTP request
type HTTPResponse struct {
	// StatusCode is the HTTP status code
	StatusCode int

	// Headers contains response headers
	Headers map[string][]string

	// Body contains the response body
	Body []byte

	// Duration is how long the request took
	Duration time.Duration
}

// applyRootCAPEM gives the transport a TLS configuration built by pkg/cert that
// trusts only caPEM. If the PEM cannot be loaded, every TLS dial fails: a bad trust
// anchor never falls back to the system roots.
func applyRootCAPEM(transport *http.Transport, caPEM []byte) {
	tlsConfig, err := cert.CreateClientTLSConfig(nil, nil, caPEM, "", tls.VersionTLS12)
	if err != nil {
		transport.DialTLSContext = func(context.Context, string, string) (net.Conn, error) {
			return nil, fmt.Errorf("workflow client root CA is not usable: %w", err)
		}
		return
	}
	transport.TLSClientConfig = tlsConfig
}

type noRedirectsKey struct{}

// errRedirectNotFollowed is the error of a request that was answered with a redirect
// while its context forbids redirects. It names no location.
var errRedirectNotFollowed = errors.New("redirects are not followed")

// withNoRedirects returns a context under which a request made through the client
// follows no redirect: the destination is exactly the URL named, as for a notify
// step of a restricted run. Requests under any other context keep redirectPolicy.
func withNoRedirects(ctx context.Context) context.Context {
	return context.WithValue(ctx, noRedirectsKey{}, true)
}

// redirectPolicy is the client's CheckRedirect: none at all under withNoRedirects,
// otherwise at most 5, each to a permitted URL on the origin of the first request.
func redirectPolicy(allowPrivate bool) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if forbidden, _ := req.Context().Value(noRedirectsKey{}).(bool); forbidden {
			return errRedirectNotFollowed
		}
		if err := checkRedirect(req, via, allowPrivate); err != nil {
			return &redirectRefusedError{err: err}
		}
		return nil
	}
}

// redirectRefusedError marks a redirect the policy refused. Its text is the policy's
// own, unchanged, so callers that print it see what they always saw; the type lets a
// caller that must not print free text classify it.
type redirectRefusedError struct{ err error }

func (e *redirectRefusedError) Error() string { return e.err.Error() }
func (e *redirectRefusedError) Unwrap() error { return e.err }

func checkRedirect(req *http.Request, via []*http.Request, allowPrivate bool) error {
	if len(via) >= 5 {
		return fmt.Errorf("stopped after 5 redirects")
	}
	if err := validateWorkflowURL(req.URL, allowPrivate); err != nil {
		return err
	}
	if len(via) > 0 && !sameOrigin(via[0].URL, req.URL) {
		return fmt.Errorf("cross-origin redirects are not permitted")
	}
	return nil
}

// newWorkflowTransport builds the transport of a workflow HTTP client: connections
// are checked against the SSRF filter unless the config allows private networks, and
// server certificates are verified against the system roots or config.RootCAPEM.
func newWorkflowTransport(config HTTPClientConfig) *http.Transport {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		MaxIdleConns:        config.MaxIdleConns,
		MaxIdleConnsPerHost: config.MaxIdleConnsPerHost,
		IdleConnTimeout:     90 * time.Second,
		Proxy:               nil,
	}
	if config.RootCAPEM != nil {
		applyRootCAPEM(transport, config.RootCAPEM)
	}
	if config.AllowPrivateNetworks {
		transport.DialContext = dialer.DialContext
	} else {
		transport.DialContext = secureDialContext(dialer)
	}
	return transport
}

// NewHTTPClient creates a new HTTP client with the specified configuration
func NewHTTPClient(config HTTPClientConfig) *HTTPClient {
	// Set defaults
	if config.Timeout == 0 {
		config.Timeout = 30 * time.Second
	}
	if config.UserAgent == "" {
		config.UserAgent = "CFGMS-Workflow-Engine/1.0"
	}
	if config.MaxIdleConns == 0 {
		config.MaxIdleConns = 100
	}
	if config.MaxIdleConnsPerHost == 0 {
		config.MaxIdleConnsPerHost = 10
	}
	if config.MaxRequestBodyBytes <= 0 {
		config.MaxRequestBodyBytes = defaultHTTPBodyLimit
	}
	if config.MaxResponseBodyBytes <= 0 {
		config.MaxResponseBodyBytes = defaultHTTPBodyLimit
	}

	transport := newWorkflowTransport(config)

	httpClient := &http.Client{
		Timeout:       config.Timeout,
		Transport:     transport,
		CheckRedirect: redirectPolicy(config.AllowPrivateNetworks),
	}

	// Create rate limiter if configured
	var rateLimiter *rate.Limiter
	if config.DefaultRateLimitConfig != nil {
		rateLimiter = rate.NewLimiter(
			rate.Limit(config.DefaultRateLimitConfig.RequestsPerSecond),
			config.DefaultRateLimitConfig.BurstSize,
		)
	}

	return &HTTPClient{
		client:      httpClient,
		rateLimiter: rateLimiter,
		config:      config,
	}
}

// ExecuteRequest executes an HTTP request with the specified configuration
func (c *HTTPClient) ExecuteRequest(ctx context.Context, httpConfig *HTTPConfig) (*HTTPResponse, error) {
	startTime := time.Now()

	// Validate configuration
	if err := c.validateHTTPConfig(httpConfig); err != nil {
		return nil, fmt.Errorf("invalid HTTP configuration: %w", err)
	}

	// Apply rate limiting
	if err := c.applyRateLimit(ctx, httpConfig); err != nil {
		return nil, fmt.Errorf("rate limit error: %w", err)
	}

	// Determine retry configuration
	retryConfig := httpConfig.Retry
	if retryConfig == nil {
		retryConfig = c.config.DefaultRetryConfig
	}

	// Execute request with retry logic
	var lastErr error
	maxAttempts := 1
	if retryConfig != nil {
		maxAttempts = retryConfig.MaxAttempts
		if maxAttempts < 1 {
			maxAttempts = 1
		}
	}

	for attempt := 1; attempt <= maxAttempts; attempt++ {
		// Execute single request
		response, err := c.executeSingleRequest(ctx, httpConfig)
		if err == nil {
			response.Duration = time.Since(startTime)
			return response, nil
		}

		lastErr = err

		// Check if we should retry
		if attempt < maxAttempts && c.shouldRetry(err, response, retryConfig) {
			delay := c.calculateRetryDelay(attempt, retryConfig)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(delay):
				// Continue to next attempt
			}
		}
	}

	return nil, fmt.Errorf("HTTP request failed after %d attempts: %w", maxAttempts, lastErr)
}

// executeSingleRequest executes a single HTTP request without retry logic
func (c *HTTPClient) executeSingleRequest(ctx context.Context, httpConfig *HTTPConfig) (*HTTPResponse, error) {
	// Create request
	req, err := c.createHTTPRequest(ctx, httpConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	// Apply authentication
	if err := c.applyAuthentication(req, httpConfig.Auth); err != nil {
		return nil, fmt.Errorf("failed to apply authentication: %w", err)
	}

	// Execute request
	startTime := time.Now()
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			// Log error but continue
			_ = err // Explicitly ignore error for cleanup operation
		}
	}()

	// Read response body
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.config.MaxResponseBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}
	if int64(len(body)) > c.config.MaxResponseBodyBytes {
		return nil, fmt.Errorf("response body exceeds %d byte limit", c.config.MaxResponseBodyBytes)
	}

	response := &HTTPResponse{
		StatusCode: resp.StatusCode,
		Headers:    resp.Header,
		Body:       body,
		Duration:   time.Since(startTime),
	}

	// Validate response status
	if err := c.validateResponseStatus(response, httpConfig); err != nil {
		return response, err
	}

	return response, nil
}

// createHTTPRequest creates an HTTP request from the configuration
func (c *HTTPClient) createHTTPRequest(ctx context.Context, httpConfig *HTTPConfig) (*http.Request, error) {
	// Prepare request body
	var bodyReader io.Reader
	if httpConfig.Body != nil {
		bodyBytes, err := c.prepareRequestBody(httpConfig.Body)
		if err != nil {
			return nil, fmt.Errorf("failed to prepare request body: %w", err)
		}
		if int64(len(bodyBytes)) > c.config.MaxRequestBodyBytes {
			return nil, fmt.Errorf("request body exceeds %d byte limit", c.config.MaxRequestBodyBytes)
		}
		bodyReader = bytes.NewReader(bodyBytes)
	}

	// Create request
	req, err := http.NewRequestWithContext(ctx, httpConfig.Method, httpConfig.URL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("failed to create HTTP request: %w", err)
	}

	// Set headers
	req.Header.Set("User-Agent", c.config.UserAgent)
	for key, value := range httpConfig.Headers {
		req.Header.Set(key, value)
	}

	// Set content type for body requests
	if httpConfig.Body != nil && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}

	return req, nil
}

// prepareRequestBody converts the body interface to bytes
func (c *HTTPClient) prepareRequestBody(body interface{}) ([]byte, error) {
	switch v := body.(type) {
	case []byte:
		return v, nil
	case string:
		return []byte(v), nil
	case nil:
		return nil, nil
	default:
		// Marshal as JSON
		return json.Marshal(v)
	}
}

// applyAuthentication applies authentication to the HTTP request
func (c *HTTPClient) applyAuthentication(req *http.Request, auth *AuthConfig) error {
	if auth == nil {
		return nil
	}

	switch auth.Type {
	case AuthTypeBearer:
		if auth.BearerToken == "" {
			return fmt.Errorf("bearer token is required for bearer authentication")
		}
		req.Header.Set("Authorization", "Bearer "+auth.BearerToken)

	case AuthTypeAPIKey:
		if auth.APIKey == "" {
			return fmt.Errorf("API key is required for API key authentication")
		}
		header := auth.APIKeyHeader
		if header == "" {
			header = "X-API-Key"
		}
		req.Header.Set(header, auth.APIKey)

	case AuthTypeBasic:
		if auth.Username == "" || auth.Password == "" {
			return fmt.Errorf("username and password are required for basic authentication")
		}
		req.SetBasicAuth(auth.Username, auth.Password)

	case AuthTypeOAuth2:
		// Design decision: OAuth2 token acquisition is the caller's responsibility; HTTPClient is a
		// transport layer only. Callers must set Authorization headers via custom headers or supply a
		// bearer token through HTTPClientConfig.
		return fmt.Errorf("OAuth2 authentication must be handled by the caller: use AuthTypeCustom with a pre-acquired token")

	case AuthTypeCustom:
		for key, value := range auth.CustomHeaders {
			req.Header.Set(key, value)
		}

	case AuthTypeNone:
		// No authentication required

	default:
		return fmt.Errorf("unsupported authentication type: %s", auth.Type)
	}

	return nil
}

// applyRateLimit applies rate limiting if configured
func (c *HTTPClient) applyRateLimit(ctx context.Context, httpConfig *HTTPConfig) error {
	// Use step-specific rate limiter if configured
	var rateLimiter *rate.Limiter
	if httpConfig.RateLimit != nil {
		rateLimiter = rate.NewLimiter(
			rate.Limit(httpConfig.RateLimit.RequestsPerSecond),
			httpConfig.RateLimit.BurstSize,
		)
	} else if c.rateLimiter != nil {
		rateLimiter = c.rateLimiter
	}

	if rateLimiter == nil {
		return nil
	}

	// Wait for rate limit or fail immediately
	if httpConfig.RateLimit != nil && !httpConfig.RateLimit.WaitOnLimit {
		if !rateLimiter.Allow() {
			return fmt.Errorf("rate limit exceeded")
		}
		return nil
	}

	// Wait for rate limit
	return rateLimiter.Wait(ctx)
}

// validateHTTPConfig validates the HTTP configuration
func (c *HTTPClient) validateHTTPConfig(httpConfig *HTTPConfig) error {
	if httpConfig.URL == "" {
		return fmt.Errorf("URL is required")
	}

	if httpConfig.Method == "" {
		return fmt.Errorf("HTTP method is required")
	}
	parsedURL, err := url.Parse(httpConfig.URL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if err := validateWorkflowURL(parsedURL, c.config.AllowPrivateNetworks); err != nil {
		return err
	}

	// Validate method
	method := strings.ToUpper(httpConfig.Method)
	validMethods := map[string]bool{
		"GET": true, "POST": true, "PUT": true, "DELETE": true,
		"PATCH": true, "HEAD": true, "OPTIONS": true,
	}
	if !validMethods[method] {
		return fmt.Errorf("invalid HTTP method: %s", httpConfig.Method)
	}

	return nil
}

func validateWorkflowURL(target *url.URL, allowPrivate bool) error {
	if target == nil {
		return fmt.Errorf("URL is required")
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return fmt.Errorf("URL scheme must be http or https")
	}
	if target.Hostname() == "" {
		return fmt.Errorf("URL hostname is required")
	}
	if target.User != nil {
		return fmt.Errorf("URL user information is not permitted")
	}
	if allowPrivate {
		return nil
	}
	host := strings.TrimSuffix(strings.ToLower(target.Hostname()), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return fmt.Errorf("private network destinations are not permitted")
	}
	if addr, err := netip.ParseAddr(host); err == nil && isForbiddenWorkflowIP(addr) {
		return fmt.Errorf("private network destinations are not permitted")
	}
	return nil
}

func secureDialContext(dialer *net.Dialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("invalid destination address: %w", err)
		}
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("resolve workflow destination: %w", err)
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("workflow destination resolved to no addresses")
		}
		for _, addr := range addrs {
			if isForbiddenWorkflowIP(addr) {
				return nil, fmt.Errorf("private network destinations are not permitted")
			}
		}
		var lastErr error
		for _, addr := range addrs {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(addr.Unmap().String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, fmt.Errorf("dial workflow destination: %w", lastErr)
	}
}

func isForbiddenWorkflowIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() ||
		addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return true
	}
	// Carrier-grade NAT and IPv4 benchmarking ranges are not globally routed
	// services and are commonly present inside infrastructure networks.
	for _, prefix := range []netip.Prefix{
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("198.18.0.0/15"),
	} {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(strings.TrimSuffix(a.Hostname(), "."), strings.TrimSuffix(b.Hostname(), ".")) &&
		effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// validateResponseStatus validates the HTTP response status code
func (c *HTTPClient) validateResponseStatus(response *HTTPResponse, httpConfig *HTTPConfig) error {
	expectedStatus := httpConfig.ExpectedStatus
	if len(expectedStatus) == 0 {
		// Default to 2xx status codes
		if response.StatusCode >= 200 && response.StatusCode < 300 {
			return nil
		}
		return fmt.Errorf("unexpected HTTP status: %d", response.StatusCode)
	}

	// Check against expected status codes
	for _, status := range expectedStatus {
		if response.StatusCode == status {
			return nil
		}
	}

	return fmt.Errorf("unexpected HTTP status: %d, expected: %v", response.StatusCode, expectedStatus)
}

// shouldRetry determines if a request should be retried
func (c *HTTPClient) shouldRetry(err error, response *HTTPResponse, retryConfig *RetryConfig) bool {
	if retryConfig == nil {
		return false
	}

	// Always retry on network errors
	if response == nil {
		return true
	}

	// Check retryable status codes
	if len(retryConfig.RetryableStatusCodes) > 0 {
		for _, code := range retryConfig.RetryableStatusCodes {
			if response.StatusCode == code {
				return true
			}
		}
		return false
	}

	// Default retryable status codes (5xx and 429)
	return response.StatusCode >= 500 || response.StatusCode == 429
}

// calculateRetryDelay calculates the delay before the next retry attempt
func (c *HTTPClient) calculateRetryDelay(attempt int, retryConfig *RetryConfig) time.Duration {
	if retryConfig == nil {
		return time.Second
	}

	delay := retryConfig.InitialDelay
	for i := 1; i < attempt; i++ {
		delay = time.Duration(float64(delay) * retryConfig.BackoffMultiplier)
		if retryConfig.MaxDelay > 0 && delay > retryConfig.MaxDelay {
			delay = retryConfig.MaxDelay
			break
		}
	}

	return delay
}
