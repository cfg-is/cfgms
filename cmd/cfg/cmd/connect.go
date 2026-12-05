// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz
package cmd

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	certbundle "github.com/cfgis/cfgms/pkg/cert/bundle"
	"github.com/cfgis/cfgms/pkg/logging"
)

var (
	connectBundlePath  string
	connectURL         string
	connectName        string
	connectTLSInsecure bool
	connectServerName  string

	disconnectTLSInsecure bool
	disconnectServerName  string
)

var connectCmd = &cobra.Command{
	Use:   "connect [<name>] [--bundle <path>] [--url <url>] [--name <name>]",
	Short: "Start a zero-standing-privilege controller session",
	Long: `Unlock the stored credential once, obtain a controller session token, and
store it in the OS-native secret store.

First time (import bundle):
  cfg connect --bundle <path> --url <https://controller:9443>

Reconnect with a named connection (no bundle re-import):
  cfg connect <name>

If the connection name is omitted and exactly one connection is registered it is
selected automatically; otherwise a numbered selection is presented on stdin.

The --url value must be an HTTPS URL for any non-loopback address.`,
	RunE: runConnect,
}

var disconnectCmd = &cobra.Command{
	Use:   "disconnect [<name>]",
	Short: "End the active controller session",
	Long: `Revoke the active controller session (DELETE /api/v1/sessions/{id}) and remove
the session token from the OS-native secret store.

With a software authenticator selected (--authenticator or CFGMS_AUTHENTICATOR) the
authenticator's stored web session is ended instead (POST /api/v1/web/logout) and its
entry cfgms/authenticator-session/<name> is removed; a person's session is not touched,
and without --authenticator no authenticator's session is touched. If the controller
refuses the logout the entry is kept, so the command can be retried.

If no active session is found, exits 0 with a notice.

Examples:
  cfg disconnect
  cfg disconnect --authenticator agent-1`,
	RunE: runDisconnect,
}

func init() {
	connectCmd.Flags().StringVar(&connectBundlePath, "bundle", "", "Admin bundle file for first-time import (requires --url)")
	connectCmd.Flags().StringVar(&connectURL, "url", "", "Controller HTTPS URL (required with --bundle)")
	connectCmd.Flags().StringVar(&connectName, "name", "", "Connection name (default: derived from --url host)")
	connectCmd.Flags().BoolVar(&connectTLSInsecure, "tls-insecure", false, "Skip TLS certificate verification (development only, env: CFGMS_TLS_INSECURE)")
	connectCmd.Flags().StringVar(&connectServerName, "server-name", "", "Override TLS server name for certificate verification")

	disconnectCmd.Flags().BoolVar(&disconnectTLSInsecure, "tls-insecure", false, "Skip TLS certificate verification (development only, env: CFGMS_TLS_INSECURE)")
	disconnectCmd.Flags().StringVar(&disconnectServerName, "server-name", "", "Override TLS server name for certificate verification")
}

// isLoopback returns true when host is a loopback address or name.
func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// requireHTTPS returns an error when rawURL uses the http scheme for a non-loopback host.
func requireHTTPS(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if strings.EqualFold(u.Scheme, "http") && !isLoopback(u.Hostname()) {
		return fmt.Errorf("session connect requires HTTPS: use https:// for %s", u.Host)
	}
	return nil
}

// deriveConnectionName extracts a connection name from the URL hostname.
func deriveConnectionName(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return "default"
	}
	return u.Hostname()
}

// parseBundleBytes deserialises YAML-encoded bundle bytes without writing a temp file.
func parseBundleBytes(data []byte) (*certbundle.Bundle, error) {
	var b certbundle.Bundle
	if err := yaml.Unmarshal(data, &b); err != nil {
		return nil, fmt.Errorf("failed to parse bundle: %w", err)
	}
	return &b, nil
}

// newClientFromBundleData builds an mTLS-capable APIClient from a parsed Bundle struct.
// apiURL overrides bundle.ControllerURL when non-empty.
// tlsInsecure skips server certificate verification (development only; prints a warning banner).
// serverName overrides the TLS server name for certificate verification; when empty, the
// hostname from apiURL is used.
func newClientFromBundleData(b *certbundle.Bundle, apiURL string, tlsInsecure bool, serverName string) (*APIClient, error) {
	baseURL := apiURL
	if baseURL == "" {
		baseURL = b.ControllerURL
	}
	// Derive server name from URL when not explicitly overridden.
	resolvedServerName := serverName
	if resolvedServerName == "" && baseURL != "" {
		if parsed, err := url.Parse(baseURL); err == nil && parsed.Hostname() != "" {
			resolvedServerName = parsed.Hostname()
		}
	}
	return NewAPIClient(&APIClientConfig{
		BaseURL:       baseURL,
		ClientCertPEM: []byte(b.CertPEM),
		ClientKeyPEM:  []byte(b.KeyPEM),
		CACertPEM:     []byte(b.CAPEM),
		ServerName:    resolvedServerName,
		TLSInsecure:   tlsInsecure,
	})
}

func runConnect(cmd *cobra.Command, args []string) error {
	ctx := context.Background()

	if connectBundlePath != "" {
		return runConnectFirstTime(ctx, args)
	}
	return runConnectReconnect(ctx, args)
}

// runConnectFirstTime handles cfg connect --bundle <path> --url <url>.
func runConnectFirstTime(ctx context.Context, args []string) error {
	if connectURL == "" {
		return fmt.Errorf("--url is required when --bundle is provided")
	}
	if err := requireHTTPS(connectURL); err != nil {
		return err
	}

	tlsInsecure := connectTLSInsecure
	if !tlsInsecure {
		tlsInsecure = os.Getenv("CFGMS_TLS_INSECURE") == "true"
	}
	serverName := connectServerName

	// Determine connection name.
	name := connectName
	if name == "" && len(args) > 0 {
		name = args[0]
	}
	if name == "" {
		name = deriveConnectionName(connectURL)
	}

	// Read bundle bytes — stored encrypted; the raw file is only read here.
	// #nosec G304 - bundle path provided by the user via --bundle flag
	bundleBytes, err := os.ReadFile(connectBundlePath)
	if err != nil {
		return fmt.Errorf("read bundle: %w", err)
	}
	b, err := parseBundleBytes(bundleBytes)
	if err != nil {
		return fmt.Errorf("parse bundle: %w", err)
	}

	// Register non-secret connection metadata.
	reg, err := newConnectionRegistry()
	if err != nil {
		return fmt.Errorf("open connection registry: %w", err)
	}
	if err := reg.Register(ConnectionEntry{
		Name:          name,
		ControllerURL: connectURL,
		AdminIdentity: b.AuditSubject,
		UnlockMethod:  "machine",
	}); err != nil {
		return fmt.Errorf("register connection: %w", err)
	}

	// Store encrypted credential.
	credStore, err := newCredentialStore()
	if err != nil {
		return fmt.Errorf("open credential store: %w", err)
	}
	if err := credStore.Store(ctx, name, bundleBytes); err != nil {
		return fmt.Errorf("store credential: %w", err)
	}

	// Build mTLS client and issue session.
	client, err := newClientFromBundleData(b, connectURL, tlsInsecure, serverName)
	if err != nil {
		return fmt.Errorf("build mTLS client: %w", err)
	}
	sessResp, err := client.IssueSession(ctx, name)
	if err != nil {
		return fmt.Errorf("issue session: %w", err)
	}

	// Store session token in OS keychain (no file on disk).
	if err := storeSessionToken(&sessionRecord{
		Token:          sessResp.Token,
		SessionID:      sessResp.SessionID,
		ControllerURL:  connectURL,
		ConnectionName: name,
		AbsoluteExpiry: sessResp.AbsoluteExpiry,
		CACertPEM:      b.CAPEM,
	}); err != nil {
		return fmt.Errorf("store session token: %w", err)
	}

	fmt.Printf("Connected as %q (expires %s)\n", name, sessResp.AbsoluteExpiry.Format(time.RFC3339))
	return nil
}

// runConnectReconnect handles cfg connect [<name>] (without --bundle).
func runConnectReconnect(ctx context.Context, args []string) error {
	reg, err := newConnectionRegistry()
	if err != nil {
		return fmt.Errorf("open connection registry: %w", err)
	}

	// Resolve the connection name.
	name := connectName
	if name == "" && len(args) > 0 {
		name = args[0]
	}
	if name == "" {
		entries, err := reg.List()
		if err != nil {
			return fmt.Errorf("list connections: %w", err)
		}
		switch len(entries) {
		case 0:
			return fmt.Errorf("no connections registered; use --bundle --url for first-time connect")
		case 1:
			name = entries[0].Name
		default:
			// Present a numbered selection on stdin.
			fmt.Println("Multiple connections available:")
			for i, e := range entries {
				fmt.Printf("  %d) %s (%s)\n", i+1, e.Name, e.ControllerURL)
			}
			fmt.Print("Select number: ")
			scanner := bufio.NewScanner(os.Stdin)
			if scanner.Scan() {
				var idx int
				if _, err := fmt.Sscanf(scanner.Text(), "%d", &idx); err != nil || idx < 1 || idx > len(entries) {
					return fmt.Errorf("invalid selection")
				}
				name = entries[idx-1].Name
			}
		}
	}

	entry, err := reg.Get(name)
	if err != nil {
		return fmt.Errorf("get connection %q: %w", name, err)
	}
	if entry == nil {
		return fmt.Errorf("connection %q not found", name)
	}

	// Unlock stored credential (machine-bound decrypt — no interactive passphrase).
	credStore, err := newCredentialStore()
	if err != nil {
		return fmt.Errorf("open credential store: %w", err)
	}
	bundleBytes, err := credStore.Load(ctx, name)
	if err != nil {
		return fmt.Errorf("load credential %q: %w", name, err)
	}

	b, err := parseBundleBytes(bundleBytes)
	if err != nil {
		return fmt.Errorf("parse stored bundle: %w", err)
	}

	tlsInsecure := connectTLSInsecure
	if !tlsInsecure {
		tlsInsecure = os.Getenv("CFGMS_TLS_INSECURE") == "true"
	}
	serverName := connectServerName

	client, err := newClientFromBundleData(b, entry.ControllerURL, tlsInsecure, serverName)
	if err != nil {
		return fmt.Errorf("build mTLS client: %w", err)
	}
	sessResp, err := client.IssueSession(ctx, name)
	if err != nil {
		return fmt.Errorf("issue session: %w", err)
	}

	if err := storeSessionToken(&sessionRecord{
		Token:          sessResp.Token,
		SessionID:      sessResp.SessionID,
		ControllerURL:  entry.ControllerURL,
		ConnectionName: name,
		AbsoluteExpiry: sessResp.AbsoluteExpiry,
		CACertPEM:      b.CAPEM,
	}); err != nil {
		return fmt.Errorf("store session token: %w", err)
	}

	// Update last-used timestamp (non-fatal).
	_ = reg.UpdateLastUsed(name, time.Now())

	fmt.Printf("Reconnected as %q (expires %s)\n", name, sessResp.AbsoluteExpiry.Format(time.RFC3339))
	return nil
}

func runDisconnect(cmd *cobra.Command, args []string) error {
	if name := selectedAuthenticator(); name != "" {
		return runAuthenticatorDisconnect(name)
	}
	ctx := context.Background()

	rec, err := loadSessionToken()
	if err != nil {
		return fmt.Errorf("load session token: %w", err)
	}
	if rec == nil {
		fmt.Println("No active session.")
		return nil
	}

	tlsInsecure, err := disconnectTLSInsecureConfirmed()
	if err != nil {
		return err
	}
	serverName := disconnectServerName

	// Authenticate the revoke request with the stored session token (Bearer).
	// Use the stored CA cert so the TLS verification matches the original connect.
	// Nil when empty → system cert pool (public CA controllers).
	var caCertPEM []byte
	if rec.CACertPEM != "" {
		caCertPEM = []byte(rec.CACertPEM)
	}
	client, err := NewAPIClient(&APIClientConfig{
		BaseURL:     rec.ControllerURL,
		BearerToken: rec.Token,
		CACertPEM:   caCertPEM,
		TLSInsecure: tlsInsecure,
		ServerName:  serverName,
	})
	if err != nil {
		return fmt.Errorf("build client: %w", err)
	}

	// Revoke server-side. This must succeed for disconnect to mean anything: a
	// session token is a replayable bearer credential, so a "Disconnected"
	// that only deletes the local copy while the server-side session stays
	// live would tell the operator the credential is dead when a retained
	// copy of it (process memory, a log, a captured request) still works.
	// RevokeSession already treats 404 as success (session already gone), so
	// this only fails on a genuine revoke failure — network error, 5xx, etc.
	// The local token is deliberately left in place on failure so `cfg
	// disconnect` remains retryable instead of losing track of an active
	// session it never actually revoked.
	if err := client.RevokeSession(ctx, rec.SessionID); err != nil {
		return fmt.Errorf("revoke session server-side: %w", err)
	}

	// Remove token from OS keychain.
	if err := deleteSessionToken(); err != nil {
		return fmt.Errorf("delete session token: %w", err)
	}

	releaseConnection(ctx, rec.ConnectionName)

	fmt.Printf("Disconnected from %q.\n", rec.ConnectionName)
	return nil
}

// disconnectTLSInsecureConfirmed resolves the disconnect TLS-skip request. A session
// token is a replayable bearer credential: skipping server verification requires
// explicit confirmation.
func disconnectTLSInsecureConfirmed() (bool, error) {
	tlsInsecure := tlsInsecureRequested(disconnectTLSInsecure)
	if tlsInsecure {
		if confirmErr := requireTLSInsecureForSession(); confirmErr != nil {
			return false, confirmErr
		}
	}
	return tlsInsecure, nil
}

// releaseConnection locks the named connection's credential (no-op for the
// machine-bound unlocker) and updates its last-used time; both are non-fatal.
func releaseConnection(ctx context.Context, connectionName string) {
	if connectionName == "" {
		return
	}
	if credStore, err := newCredentialStore(); err == nil {
		_ = credStore.Lock(ctx, connectionName)
	}
	if reg, err := newConnectionRegistry(); err == nil {
		_ = reg.UpdateLastUsed(connectionName, time.Now())
	}
}

// runAuthenticatorDisconnect is `cfg disconnect --authenticator <name>`: end the
// authenticator's stored web session on the controller and remove its entry. It never
// touches the person's session.
func runAuthenticatorDisconnect(name string) error {
	session, err := openAuthenticatorSession(context.Background(), name, "",
		tlsInsecureRequested(disconnectTLSInsecure), disconnectServerName)
	if err != nil {
		return err
	}
	entry, state, err := session.loadEntry()
	if err != nil {
		return fmt.Errorf("read the stored session of authenticator %q: %s", name, logging.SanitizeLogValue(err.Error()))
	}
	switch state {
	case entryMissing:
		fmt.Println("No active session.")
		return nil
	case entryForeign:
		// Deleted by loadEntry without a request: its URL and CA are not trusted.
		fmt.Printf("Removed a stored session entry of authenticator %q that it cannot use; nothing was ended on the controller.\n", name)
		return nil
	case entryExpired:
		// Past its absolute expiry the session cannot be live: no request needed.
		err = deleteSessionRecord(session.key)
	default:
		err = session.end(entry)
	}
	if err != nil {
		return fmt.Errorf("end the session of authenticator %q: %w", name, err)
	}
	fmt.Printf("Disconnected authenticator %q.\n", name)
	return nil
}
