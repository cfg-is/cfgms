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

With --bundle, a connection name that is signing-key or begins with signing-key. or
authenticator. (in any letter case) is refused, whether given or derived from the
--url host: cfg stores signing keys and authenticators under those names. Use
--name <other> then.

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

// resolveBundleServerName returns serverName, or the host of baseURL when it is empty.
func resolveBundleServerName(baseURL, serverName string) string {
	if serverName != "" || baseURL == "" {
		return serverName
	}
	if parsed, err := url.Parse(baseURL); err == nil && parsed.Hostname() != "" {
		return parsed.Hostname()
	}
	return serverName
}

func runConnect(cmd *cobra.Command, args []string) error {
	ctx := context.Background()

	if connectBundlePath != "" {
		return runConnectFirstTime(ctx, args)
	}
	return runConnectReconnect(ctx, args)
}

// connectTLS resolves the TLS-skip request and server name of a connect.
func connectTLS() (tlsInsecure bool, serverName string) {
	return tlsInsecureRequested(connectTLSInsecure), connectServerName
}

// givenConnectionName is the connection name the operator gave: --name, else the first
// argument, else empty.
func givenConnectionName(args []string) string {
	if connectName != "" {
		return connectName
	}
	if len(args) > 0 {
		return args[0]
	}
	return ""
}

// firstConnectName checks --url and returns the name the new connection is stored under.
func firstConnectName(args []string) (string, error) {
	if connectURL == "" {
		return "", fmt.Errorf("--url is required when --bundle is provided")
	}
	if err := requireHTTPS(connectURL); err != nil {
		return "", err
	}
	return bundleConnectionName(givenConnectionName(args), connectURL)
}

// runConnectFirstTime handles cfg connect --bundle <path> --url <url>.
func runConnectFirstTime(ctx context.Context, args []string) error {
	name, err := firstConnectName(args)
	if err != nil {
		return err
	}
	tlsInsecure, serverName := connectTLS()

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
	if err := importConnection(ctx, name, connectURL, b, bundleBytes); err != nil {
		return err
	}

	// Issue the session bound to a new device key and store both (OS keychain, no file).
	sessResp, err := (&bundleSignIn{
		bundle: b, controller: connectURL, connection: name, caCertPEM: b.CAPEM,
		tlsInsecure: tlsInsecure, serverName: serverName,
	}).run(ctx)
	if err != nil {
		return err
	}

	fmt.Printf("Connected as %q (expires %s)\n", name, sessResp.AbsoluteExpiry.Format(time.RFC3339))
	return nil
}

// importConnection registers the non-secret connection metadata and stores the
// encrypted credential.
func importConnection(ctx context.Context, name, controllerURL string, b *certbundle.Bundle, bundleBytes []byte) error {
	reg, err := newConnectionRegistry()
	if err != nil {
		return fmt.Errorf("open connection registry: %w", err)
	}
	if err := reg.Register(ConnectionEntry{
		Name:          name,
		ControllerURL: controllerURL,
		AdminIdentity: b.AuditSubject,
		UnlockMethod:  "machine",
	}); err != nil {
		return fmt.Errorf("register connection: %w", err)
	}
	credStore, err := newCredentialStore()
	if err != nil {
		return fmt.Errorf("open credential store: %w", err)
	}
	if err := credStore.Store(ctx, name, bundleBytes); err != nil {
		return fmt.Errorf("store credential: %w", err)
	}
	return nil
}

// selectConnection returns the connection to reconnect to: the named one, the only
// registered one, or the one picked from a numbered list on stdin.
func selectConnection(reg *ConnectionRegistry, args []string) (string, error) {
	if name := givenConnectionName(args); name != "" {
		return name, nil
	}
	entries, err := reg.List()
	if err != nil {
		return "", fmt.Errorf("list connections: %w", err)
	}
	switch len(entries) {
	case 0:
		return "", fmt.Errorf("no connections registered; use --bundle --url for first-time connect")
	case 1:
		return entries[0].Name, nil
	}
	// Present a numbered selection on stdin.
	fmt.Println("Multiple connections available:")
	for i, e := range entries {
		fmt.Printf("  %d) %s (%s)\n", i+1, e.Name, e.ControllerURL)
	}
	fmt.Print("Select number: ")
	scanner := bufio.NewScanner(os.Stdin)
	if !scanner.Scan() {
		return "", nil
	}
	var idx int
	if _, err := fmt.Sscanf(scanner.Text(), "%d", &idx); err != nil || idx < 1 || idx > len(entries) {
		return "", fmt.Errorf("invalid selection")
	}
	return entries[idx-1].Name, nil
}

// runConnectReconnect handles cfg connect [<name>] (without --bundle).
func runConnectReconnect(ctx context.Context, args []string) error {
	reg, err := newConnectionRegistry()
	if err != nil {
		return fmt.Errorf("open connection registry: %w", err)
	}
	name, err := selectConnection(reg, args)
	if err != nil {
		return err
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

	tlsInsecure, serverName := connectTLS()
	sessResp, err := (&bundleSignIn{
		bundle: b, controller: entry.ControllerURL, connection: name, caCertPEM: b.CAPEM,
		tlsInsecure: tlsInsecure, serverName: serverName,
	}).run(ctx)
	if err != nil {
		return err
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

	// A session whose device key is gone cannot be revoked: a revoke needs a proof.
	key, keyErr := sessionDeviceKey(rec)
	if keyErr != nil {
		return disconnectWithoutKey(ctx, rec)
	}

	tlsInsecure, err := disconnectTLSInsecureConfirmed()
	if err != nil {
		return err
	}

	// Authenticate the revoke request with the stored session (DPoP-bound to its key).
	// Use the stored CA cert so the TLS verification matches the original connect.
	client, err := NewAPIClient(sessionClientConfig(rec, key, tlsInsecure, disconnectServerName))
	if err != nil {
		return fmt.Errorf("build client: %w", err)
	}

	// Revoke server-side. This must succeed for disconnect to mean anything: a
	// session token is a credential, so a "Disconnected" that only deletes the local
	// copy while the server-side session stays live would tell the operator the
	// credential is dead when a retained copy of it (process memory, a log, a captured
	// request) might still be usable. RevokeSession already treats 404 as success
	// (session already gone), so this only fails on a genuine revoke failure — network
	// error, 5xx, etc. The local record is deliberately left in place on failure so
	// `cfg disconnect` remains retryable instead of losing track of an active session
	// it never actually revoked.
	if err := client.RevokeSession(ctx, rec.SessionID); err != nil {
		return fmt.Errorf("revoke session server-side: %w", err)
	}

	// Remove the record and its device key from the OS keychain.
	if err := deleteBoundSession(sessionTokenKey); err != nil {
		return fmt.Errorf("delete session token: %w", err)
	}

	releaseConnection(ctx, rec.ConnectionName)

	fmt.Printf("Disconnected from %q.\n", rec.ConnectionName)
	return nil
}

// disconnectWithoutKey ends the local side of a session whose device key is missing or
// unusable. It sends nothing: without the key no proof can be made, so the session on
// the controller is left to expire unless an administrator revokes it.
func disconnectWithoutKey(ctx context.Context, rec *sessionRecord) error {
	if err := deleteBoundSession(sessionTokenKey); err != nil {
		return fmt.Errorf("delete session token: %w", err)
	}
	releaseConnection(ctx, rec.ConnectionName)
	fmt.Printf("Disconnected from %q locally: its device key is missing or unusable, so the session cannot be revoked from this device "+
		"and ends on the controller at its expiry (%s) unless an administrator revokes it.\n",
		logging.SanitizeLogValue(rec.ConnectionName), rec.AbsoluteExpiry.Format(time.RFC3339))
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
		err = session.deleteIfStillHolds(entry)
	default:
		err = session.end(entry)
	}
	if err != nil {
		return fmt.Errorf("end the session of authenticator %q: %w", name, err)
	}
	fmt.Printf("Disconnected authenticator %q.\n", name)
	return nil
}
